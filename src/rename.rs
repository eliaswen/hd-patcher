//! Gives the patched app its own package name and label, so it installs next
//! to the original instead of conflicting with it.
//!
//! The code is untouched: class names stay as they are, which works because
//! the manifest names its components in full. What has to change is
//! - the manifest's `package`;
//! - provider authorities, which must be unique on a device and which the
//!   app's libraries build from the package name at run time;
//! - the package name inside `resources.arsc`, because the game looks
//!   resources up with `getIdentifier(name, type, getPackageName())`;
//! - the label of the application and of its launcher activity.

use anyhow::{Context, Result, bail, ensure};

use crate::axml::{
    RES_STRING_POOL_TYPE, RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_TYPE,
    TYPE_STRING, UTF8_FLAG, string_pool, u16_at, u32_at,
};

const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const LABEL_ATTR: u32 = 0x0101_0001;
const NAME_ATTR: u32 = 0x0101_0003;
const AUTHORITIES_ATTR: u32 = 0x0101_0018;
/// String pool flag: the strings are sorted (untrue once some are appended).
const SORTED_FLAG: u32 = 1;
/// `resources.arsc` stores the name in 128 UTF-16 units, NUL included.
const MAX_PACKAGE_LEN: usize = 127;
/// Longer labels are useless, and this keeps every pool length encodable.
const MAX_LABEL_LEN: usize = 1000;

/// The package name and label of the patched app. The default names the
/// supported game version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
    /// Android package name (application ID).
    pub package: String,
    /// Name shown in the launcher, in every language.
    pub label: String,
}

impl Default for AppIdentity {
    fn default() -> Self {
        Self {
            package: "com.supercell.hayday.v1_43_150".into(),
            label: "Hay Day 1.43.150".into(),
        }
    }
}

impl AppIdentity {
    /// Check that Android would accept the names.
    pub fn validate(&self) -> Result<()> {
        let segment_ok = |s: &str| {
            s.starts_with(|c: char| c.is_ascii_alphabetic())
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        ensure!(
            self.package.contains('.') && self.package.split('.').all(segment_ok),
            "invalid package name {:?}: it needs at least two dot-separated parts, each starting with a letter and made of letters, digits and underscores",
            self.package
        );
        ensure!(
            self.package.len() <= MAX_PACKAGE_LEN,
            "the package name is longer than {MAX_PACKAGE_LEN} characters"
        );
        ensure!(
            !self.label.trim().is_empty() && !self.label.contains(char::is_control),
            "the app name must not be empty or contain control characters"
        );
        ensure!(
            self.label.len() <= MAX_LABEL_LEN,
            "the app name is longer than {MAX_LABEL_LEN} bytes"
        );
        Ok(())
    }
}

/// A renamed `AndroidManifest.xml`.
#[derive(Debug)]
pub struct RenamedManifest {
    pub data: Vec<u8>,
    /// The package name it had before.
    pub old_package: String,
}

/// Apply `identity` to a compiled manifest.
pub fn manifest(manifest: &[u8], identity: &AppIdentity) -> Result<RenamedManifest> {
    ensure!(
        u16_at(manifest, 0)? == RES_XML_TYPE,
        "not a binary XML document"
    );
    let header = u16_at(manifest, 2)? as usize;
    ensure!(
        u16_at(manifest, header)? == RES_STRING_POOL_TYPE,
        "the manifest does not start with a string pool"
    );
    let pool_end = header + u32_at(manifest, header + 4)? as usize;
    let pool = manifest
        .get(header..pool_end)
        .context("truncated binary XML")?;

    // Appending strings keeps every existing index valid, including the
    // attribute names the resource map refers to by position.
    let mut strings = string_pool(pool)?;
    let original_strings = strings.len();
    let mut body = manifest[pool_end..].to_vec();
    let mut resource_ids: Vec<u32> = Vec::new();
    let mut old_package: Option<String> = None;
    let mut old_label: Option<(u8, u32)> = None;

    let mut at = 0;
    while at < body.len() {
        let kind = u16_at(&body, at)?;
        let header_size = u16_at(&body, at + 2)? as usize;
        let size = u32_at(&body, at + 4)? as usize;
        ensure!(
            size >= 8 && header_size <= size && size <= body.len() - at,
            "bad binary XML chunk size"
        );
        let chunk = &mut body[at..at + size];
        at += size;
        if kind == RES_XML_RESOURCE_MAP_TYPE {
            resource_ids = chunk[header_size..]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|b| u32::from_le_bytes(*b))
                .collect();
        }
        if kind != RES_XML_START_ELEMENT_TYPE {
            continue;
        }

        let element = strings
            .get(u32_at(chunk, header_size + 4)? as usize)
            .context("bad element name")?
            .clone();
        // Libraries and other apps refer to declared permissions by name, so
        // renaming them needs more care than the supported build calls for.
        ensure!(
            element != "permission",
            "cannot rename an app that declares its own permissions"
        );
        let is_component = matches!(
            element.as_str(),
            "application" | "activity" | "activity-alias" | "service" | "receiver" | "provider"
        );
        for attr in attributes(chunk, header_size)? {
            let name = u32_at(chunk, attr + 4)? as usize;
            let id = resource_ids.get(name).copied().unwrap_or(0);
            let value = (chunk[attr + 15], u32_at(chunk, attr + 16)?);
            let text = if value.0 == TYPE_STRING {
                strings.get(value.1 as usize).cloned()
            } else {
                None
            };

            let new = if element == "manifest"
                && id == 0
                && strings.get(name).map(String::as_str) == Some("package")
            {
                old_package = Some(text.context("the manifest's package is not a string")?);
                identity.package.clone()
            } else if element == "provider" && id == AUTHORITIES_ATTR {
                let old = old_package.as_deref().context("no package name")?;
                rename_authorities(
                    &text.context("a provider authority is not a plain string")?,
                    old,
                    &identity.package,
                )?
            } else if element == "application" && id == LABEL_ATTR {
                old_label = Some(value);
                identity.label.clone()
            } else if is_component && id == LABEL_ATTR && old_label == Some(value) {
                identity.label.clone()
            } else {
                if is_component && id == NAME_ATTR {
                    // `.Foo` and `Foo` are resolved against the package.
                    ensure!(
                        text.as_deref().is_some_and(|t| t.find('.') > Some(0)),
                        "cannot rename an app with relative component names"
                    );
                }
                continue;
            };
            let index = (strings.len() as u32).to_le_bytes();
            strings.push(new);
            chunk[attr + 8..attr + 12].copy_from_slice(&index);
            chunk[attr + 15] = TYPE_STRING;
            chunk[attr + 16..attr + 20].copy_from_slice(&index);
        }
    }

    let old_package = old_package.context("the manifest has no package name")?;
    ensure!(
        old_label.is_some(),
        "the manifest has no application label to replace"
    );
    let mut data = manifest[..header].to_vec();
    data.extend(append_strings(pool, &strings[original_strings..])?);
    data.extend(body);
    let size = u32::try_from(data.len())?;
    data[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(RenamedManifest { data, old_package })
}

/// Offsets of a start element's attributes within its chunk.
fn attributes(chunk: &[u8], ext: usize) -> Result<Vec<usize>> {
    let start = ext + u16_at(chunk, ext + 8)? as usize;
    let size = u16_at(chunk, ext + 10)? as usize;
    let count = u16_at(chunk, ext + 12)? as usize;
    ensure!(
        count == 0 || (size >= 20 && start + count * size <= chunk.len()),
        "bad binary XML attributes"
    );
    Ok((0..count).map(|index| start + index * size).collect())
}

/// Move each `;`-separated authority from the `old` package to the `new` one.
fn rename_authorities(authorities: &str, old: &str, new: &str) -> Result<String> {
    let renamed: Vec<String> = authorities
        .split(';')
        .map(|authority| match authority.strip_prefix(old) {
            Some(rest) if rest.is_empty() || rest.starts_with('.') => Ok(format!("{new}{rest}")),
            // Left alone, it would still conflict with the original app.
            _ => bail!("provider authority {authority} is not derived from the package name"),
        })
        .collect::<Result<_>>()?;
    Ok(renamed.join(";"))
}

/// Add strings to the end of a string pool chunk.
fn append_strings(pool: &[u8], added: &[String]) -> Result<Vec<u8>> {
    let header_size = u16_at(pool, 2)? as usize;
    let count = u32_at(pool, 8)? as usize;
    let flags = u32_at(pool, 16)?;
    let strings_start = u32_at(pool, 20)? as usize;
    ensure!(
        u32_at(pool, 12)? == 0,
        "styled strings are not supported in the manifest"
    );
    let offsets_end = header_size + 4 * count;
    ensure!(
        header_size >= 28 && offsets_end <= strings_start && strings_start <= pool.len(),
        "bad string pool"
    );

    let mut data = pool[strings_start..].to_vec();
    let mut offsets = Vec::new();
    for string in added {
        offsets.extend((data.len() as u32).to_le_bytes());
        let units: Vec<u16> = string.encode_utf16().collect();
        if flags & UTF8_FLAG != 0 {
            for len in [units.len(), string.len()] {
                if len > 0x7f {
                    data.push(0x80 | (len >> 8) as u8);
                }
                data.push(len as u8);
            }
            data.extend(string.as_bytes());
            data.push(0);
        } else {
            data.extend((units.len() as u16).to_le_bytes());
            data.extend(units.iter().flat_map(|u| u.to_le_bytes()));
            data.extend([0, 0]);
        }
    }
    data.resize(data.len().next_multiple_of(4), 0);

    let mut out = pool[..offsets_end].to_vec();
    out.extend(&offsets);
    out.extend(&pool[offsets_end..strings_start]);
    let new_start = out.len();
    out.extend(data);
    let size = out.len();
    for (at, value) in [
        (4, size),
        (8, count + added.len()),
        (16, (flags & !SORTED_FLAG) as usize),
        (20, new_start),
    ] {
        out[at..at + 4].copy_from_slice(&u32::try_from(value)?.to_le_bytes());
    }
    Ok(out)
}

/// Rename the package called `old` in a `resources.arsc`, in place.
pub fn resource_table(table: &mut [u8], old: &str, new: &str) -> Result<()> {
    const NAME: usize = 12;
    const NAME_LEN: usize = 256;

    ensure!(u16_at(table, 0)? == RES_TABLE_TYPE, "not a resource table");
    let mut at = u16_at(table, 2)? as usize;
    let mut renamed = false;
    while at < table.len() {
        let size = u32_at(table, at + 4)? as usize;
        ensure!(
            size >= 8 && size <= table.len() - at,
            "bad resource table chunk size"
        );
        if u16_at(table, at)? == RES_TABLE_PACKAGE_TYPE {
            let field = table[at..at + size]
                .get_mut(NAME..NAME + NAME_LEN)
                .context("truncated resource package")?;
            let units: Vec<u16> = field
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .take_while(|&unit| unit != 0)
                .collect();
            if String::from_utf16_lossy(&units) == old {
                let mut bytes: Vec<u8> = new.encode_utf16().flat_map(u16::to_le_bytes).collect();
                ensure!(bytes.len() < NAME_LEN, "the package name is too long");
                bytes.resize(NAME_LEN, 0);
                field.copy_from_slice(&bytes);
                renamed = true;
            }
        }
        at += size;
    }
    ensure!(renamed, "the resource table has no package named {old}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(strings: &[&str], utf8: bool) -> Vec<u8> {
        let mut empty = Vec::new();
        empty.extend(RES_STRING_POOL_TYPE.to_le_bytes());
        empty.extend(28u16.to_le_bytes());
        let flags = if utf8 { UTF8_FLAG } else { 0 };
        for value in [28, 0, 0, flags | SORTED_FLAG, 28, 0] {
            empty.extend(value.to_le_bytes());
        }
        let strings: Vec<String> = strings.iter().map(|s| s.to_string()).collect();
        append_strings(&empty, &strings).unwrap()
    }

    #[test]
    fn appended_strings_keep_existing_ones() {
        let long = "é".repeat(200);
        for utf8 in [true, false] {
            let before = pool(&["name", "日本"], utf8);
            let after = append_strings(&before, &["new".into(), long.clone()]).unwrap();
            assert_eq!(after.len() % 4, 0);
            assert_eq!(u32_at(&after, 4).unwrap() as usize, after.len());
            assert_eq!(u32_at(&after, 16).unwrap() & SORTED_FLAG, 0);
            assert_eq!(
                string_pool(&after).unwrap(),
                ["name", "日本", "new", long.as_str()]
            );
        }
    }

    #[test]
    fn authorities_follow_the_package() {
        assert_eq!(
            rename_authorities("a.b.files;a.b", "a.b", "c.d").unwrap(),
            "c.d.files;c.d"
        );
        assert!(rename_authorities("a.bc.files", "a.b", "c.d").is_err());
    }

    #[test]
    fn identities_are_validated() {
        AppIdentity::default().validate().unwrap();
        let with = |package: &str, label: &str| AppIdentity {
            package: package.into(),
            label: label.into(),
        };
        for package in ["", "hayday", "a..b", "a.1b", "a.b-c", "a.é", ".a.b"] {
            assert!(with(package, "x").validate().is_err(), "{package}");
        }
        assert!(
            with(&format!("a.{}", "b".repeat(126)), "x")
                .validate()
                .is_err()
        );
        assert!(with("a.b", " ").validate().is_err());
        assert!(with("a.b", "x\n").validate().is_err());
    }
}
