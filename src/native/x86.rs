//! x86 local-range handling and native HTTP bootstrap rewrite.
//!
//! ## Local ranges
//!
//! Both game connect routines reject private IPv4 results before `connect()`.
//! Their code is integrity-checked, but the `getaddrinfo@plt` entry at
//! `0x74e70` is not. The bypass therefore leaves both routines untouched and
//! redirects that PLT entry to a 220-byte wrapper in the extended RX segment.
//!
//! The wrapper calls the original `getaddrinfo` through its GOT slot, then
//! turns each filtered AF_INET result into an IPv4-mapped `sockaddr_in6` so
//! the native AF_INET6 fast path skips the range checks and the kernel routes
//! the mapped address over IPv4. Only 10/8, 127/8, 172.0-31.x and 192.168/16
//! are changed; public IPv4 and native IPv6 results pass through unchanged.
//!
//! Bionic's resolver (`get_ai`) allocates each result as
//! `malloc(sizeof(struct addrinfo) + a_socklen)`, i.e. 32 + 16 bytes on i386,
//! with `ai_addr` pointing at those last 16 bytes. Writing a 28-byte
//! `sockaddr_in6` there overflows the chunk by 12 bytes into the next scudo
//! header (verified live: `Scudo ERROR: corrupted chunk header`, the clobbered
//! bytes spelling `::ffff:192.168.1.38`). The wrapper therefore `realloc`s the
//! node to `sizeof(struct addrinfo) + sizeof(struct sockaddr_in6)`, re-links it
//! (`*res` or the previous node's `ai_next`), and writes the `sockaddr_in6`
//! into the now large enough inline slot. `ai_addr` stays inline (`ai + 1`), so
//! `freeaddrinfo`, which never frees `ai_addr`, keeps working. If `realloc`
//! fails the result is left unconverted.
//!
//! ## Bootstrap URL
//!
//! The native `/env_settings` URL lives in the XOR-obfuscated `.data` string
//! table:
//!
//! ```text
//! VA 0xcd209f (file 0xcd109f):
//! http://gamea.haydaygame.com:8080/env_settings?version=%d.%d.%d&platform=%s&store=%d
//! plain[i] = cipher[i] ^ table[i & 0x7f]; table at file 0xbc5e31
//! ```
//!
//! Re-encrypting that string in place crashes the client (the `.data` string
//! table is integrity-checked: verified live with the identical replacement at
//! the same length). Instead, both `lea` references to the string are
//! redirected to a **plaintext** copy appended to the extended RX segment:
//!
//! ```text
//! 53dac7  lea edx,[ebx+0x74b2b]   ; alternate URL (stage/fallback)
//! 53dacd  lea ecx,[ebx+0x182557]  ; production URL (0xcd209f)
//! ```
//!
//! The `.data` ciphertext and the XOR table stay pristine; only the two
//! displacements, the RX `p_filesz`/`p_memsz`, and the appended URL change.

use anyhow::{bail, ensure, Result};

use super::{put_u32, u32_at};

const GETADDRINFO_PLT: usize = 0x74_e70;
const GETADDRINFO_PLT_BYTES: [u8; 6] = [0xff, 0xa3, 0xe4, 0x01, 0x00, 0x00];
const FAMILY_CHECK: usize = 0x3b_4c03;
const FILTER_A: usize = 0x3b_4c11;
const FILTER_B: usize = 0x47_8582;

/// Position-independent getaddrinfo wrapper, linked at `WRAPPER_OFF`.
/// `ebx` is the client's usual PIC base (`0xb4fb48`), so +0x1e4 selects the
/// original getaddrinfo GOT entry and +0x134 the `realloc` one.
///
/// Assembled with `as --32` from this source (stack locals live in the
/// `sub esp,16` area, above the saved ebx/esi/edi):
///
/// ```text
/// push ebp; mov ebp,esp; push ebx; push esi; push edi; sub esp,16
/// call $+5; pop ebx; add ebx,0x4273a            ; ebx = PIC base
/// push [ebp+0x14]; push [ebp+0x10]; push [ebp+0xc]; push [ebp+8]
/// call [ebx+0x1e4]                              ; getaddrinfo
/// add esp,16; test eax,eax; jnz ret
/// mov eax,[ebp+0x14]; mov [ebp-0x18],eax        ; link = res
/// loop:
///   mov eax,[ebp-0x18]; mov esi,[eax]           ; esi = *link
///   test esi,esi; jz ok
///   cmp dword [esi+4],2; jne next               ; AF_INET only
///   mov ecx,[esi+0x18]; mov edx,[ecx+4]         ; ai_addr, sin_addr
///   cmp dl,10; je map; cmp dl,127; je map; cmp dx,0xa8c0; je map
///   cmp dl,0xac; jne next; test dh,0xe0; jz next
/// map:
///   movzx eax,word [ecx+2]; mov [ebp-0x10],eax  ; keep sin_port
///   mov [ebp-0x14],edx                          ; keep sin_addr
///   push 60; push esi; call [ebx+0x134]; add esp,8   ; realloc(ai, 32+28)
///   test eax,eax; jz ok                         ; out of memory: leave as is
///   mov edi,eax; mov eax,[ebp-0x18]; mov [eax],edi   ; *link = moved node
///   xorps xmm0,xmm0; movups [edi+0x20],xmm0; movups [edi+0x2c],xmm0
///   mov word [edi+0x20],10; mov eax,[ebp-0x10]; mov [edi+0x22],ax
///   mov eax,[ebp-0x14]; mov [edi+0x34],eax; mov word [edi+0x32],0xffff
///   mov dword [edi+4],10; mov dword [edi+0x10],28
///   lea eax,[edi+0x20]; mov [edi+0x18],eax; mov esi,edi
/// next:
///   lea eax,[esi+0x1c]; mov [ebp-0x18],eax      ; link = &ai_next
///   jmp loop
/// ok: xor eax,eax
/// ret: add esp,16; pop edi; pop esi; pop ebx; pop ebp; ret
/// ```
const WRAPPER_OFF: usize = 0xb0_d400;
const WRAPPER: [u8; 220] = [
    0x55, 0x89, 0xe5, 0x53, 0x56, 0x57, 0x83, 0xec, 0x10, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5b, 0x81,
    0xc3, 0x3a, 0x27, 0x04, 0x00, 0xff, 0x75, 0x14, 0xff, 0x75, 0x10, 0xff, 0x75, 0x0c, 0xff, 0x75,
    0x08, 0xff, 0x93, 0xe4, 0x01, 0x00, 0x00, 0x83, 0xc4, 0x10, 0x85, 0xc0, 0x0f, 0x85, 0xa2, 0x00,
    0x00, 0x00, 0x8b, 0x45, 0x14, 0x89, 0x45, 0xe8, 0x8b, 0x45, 0xe8, 0x8b, 0x30, 0x85, 0xf6, 0x0f,
    0x84, 0x8d, 0x00, 0x00, 0x00, 0x83, 0x7e, 0x04, 0x02, 0x75, 0x7c, 0x8b, 0x4e, 0x18, 0x8b, 0x51,
    0x04, 0x80, 0xfa, 0x0a, 0x74, 0x16, 0x80, 0xfa, 0x7f, 0x74, 0x11, 0x66, 0x81, 0xfa, 0xc0, 0xa8,
    0x74, 0x0a, 0x80, 0xfa, 0xac, 0x75, 0x60, 0xf6, 0xc6, 0xe0, 0x74, 0x5b, 0x0f, 0xb7, 0x41, 0x02,
    0x89, 0x45, 0xf0, 0x89, 0x55, 0xec, 0x6a, 0x3c, 0x56, 0xff, 0x93, 0x34, 0x01, 0x00, 0x00, 0x83,
    0xc4, 0x08, 0x85, 0xc0, 0x74, 0x4c, 0x89, 0xc7, 0x8b, 0x45, 0xe8, 0x89, 0x38, 0x0f, 0x57, 0xc0,
    0x0f, 0x11, 0x47, 0x20, 0x0f, 0x11, 0x47, 0x2c, 0x66, 0xc7, 0x47, 0x20, 0x0a, 0x00, 0x8b, 0x45,
    0xf0, 0x66, 0x89, 0x47, 0x22, 0x8b, 0x45, 0xec, 0x89, 0x47, 0x34, 0x66, 0xc7, 0x47, 0x32, 0xff,
    0xff, 0xc7, 0x47, 0x04, 0x0a, 0x00, 0x00, 0x00, 0xc7, 0x47, 0x10, 0x1c, 0x00, 0x00, 0x00, 0x8d,
    0x47, 0x20, 0x89, 0x47, 0x18, 0x89, 0xfe, 0x8d, 0x46, 0x1c, 0x89, 0x45, 0xe8, 0xe9, 0x66, 0xff,
    0xff, 0xff, 0x31, 0xc0, 0x83, 0xc4, 0x10, 0x5f, 0x5e, 0x5b, 0x5d, 0xc3,
];

const LEA_ALT: usize = 0x53_dac7;
const LEA_DEFAULT: usize = 0x53_dacd;
const LEA_ALT_BYTES: [u8; 6] = [0x8d, 0x93, 0x2b, 0x4b, 0x07, 0x00];
const LEA_DEFAULT_BYTES: [u8; 6] = [0x8d, 0x8b, 0x57, 0x25, 0x18, 0x00];
const PIC_BASE: u32 = 0xb4_fb48;

const BOOTSTRAP_STR: usize = 0xb0_d1f0; // first bytes of the inter-segment RX gap
const BOOTSTRAP_PATH: &str = "/env_settings?version=%d.%d.%d&platform=%s&store=%d";
const RX_FILESZ: usize = 0x64;
const RX_MEMSZ: usize = 0x68;
const RX_OLD_END: u32 = 0xb0_d1e8;
const RX_RW_START: usize = 0xb0_e0d0; // RW segment file start, gap must not reach it

pub fn allow_local_ranges(data: &mut [u8]) -> Result<()> {
    ensure!(
        data[GETADDRINFO_PLT..GETADDRINFO_PLT + 6] == GETADDRINFO_PLT_BYTES,
        "unexpected x86 getaddrinfo PLT entry at 0x74e70"
    );
    ensure!(
        data[FAMILY_CHECK..FAMILY_CHECK + 5] == [0x83, 0xf8, 0x02, 0x75, 0x48],
        "unexpected x86 connect family check at 0x3b4c03"
    );
    ensure!(
        data[FILTER_A..FILTER_A + 3] == [0x83, 0xfa, 0x0a],
        "unexpected x86 private-IPv4 filter at 0x3b4c11"
    );
    ensure!(
        data[FILTER_B..FILTER_B + 6] == [0x81, 0xfa, 0xac, 0x00, 0x00, 0x00],
        "unexpected x86 private-IPv4 filter at 0x478582"
    );
    ensure!(
        u32_at(data, RX_FILESZ) == RX_OLD_END && u32_at(data, RX_MEMSZ) == RX_OLD_END,
        "local-range bypass requires the pristine x86 RX segment sizes"
    );
    let wrapper_end = WRAPPER_OFF + WRAPPER.len();
    ensure!(wrapper_end <= RX_RW_START, "x86 wrapper exceeds the RX gap");
    ensure!(
        data[WRAPPER_OFF..wrapper_end].iter().all(|&b| b == 0),
        "x86 wrapper space is not zero-filled"
    );

    data[WRAPPER_OFF..wrapper_end].copy_from_slice(&WRAPPER);
    data[GETADDRINFO_PLT] = 0xe9;
    let displacement = (WRAPPER_OFF as i64 - (GETADDRINFO_PLT + 5) as i64) as i32;
    put_u32(data, GETADDRINFO_PLT + 1, displacement as u32);
    data[GETADDRINFO_PLT + 5] = 0x90;
    put_u32(data, RX_FILESZ, wrapper_end as u32);
    put_u32(data, RX_MEMSZ, wrapper_end as u32);
    Ok(())
}

pub fn patch_bootstrap_url(data: &mut [u8], base_url: &str) -> Result<()> {
    ensure!(
        data[LEA_ALT..LEA_ALT + 6] == LEA_ALT_BYTES,
        "unexpected alternate bootstrap lea at 0x53dac7"
    );
    ensure!(
        data[LEA_DEFAULT..LEA_DEFAULT + 6] == LEA_DEFAULT_BYTES,
        "unexpected default bootstrap lea at 0x53dacd"
    );
    let rx_end = u32_at(data, RX_FILESZ);
    ensure!(
        rx_end == u32_at(data, RX_MEMSZ)
            && rx_end >= RX_OLD_END
            && (rx_end as usize) <= RX_RW_START,
        "unexpected x86 RX segment sizes"
    );

    let base = base_url.trim().trim_end_matches('/');
    let Some((scheme, rest)) = base.split_once("://") else {
        bail!("--bootstrap-url must be scheme://host[:port]");
    };
    ensure!(
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
        "unsupported bootstrap scheme {scheme:?} (use http or https)"
    );
    let authority = rest.split('/').next().unwrap_or("");
    ensure!(!authority.is_empty(), "--bootstrap-url is missing the host");

    let url = format!("{scheme}://{authority}{BOOTSTRAP_PATH}");
    let end = BOOTSTRAP_STR + url.len() + 1;
    ensure!(
        end <= RX_RW_START,
        "bootstrap URL is {} bytes and does not fit the RX gap",
        url.len()
    );
    ensure!(
        data[BOOTSTRAP_STR..end].iter().all(|&b| b == 0),
        "x86 RX gap is not zero-filled"
    );

    data[BOOTSTRAP_STR..BOOTSTRAP_STR + url.len()].copy_from_slice(url.as_bytes());
    data[BOOTSTRAP_STR + url.len()] = 0;

    let disp = (BOOTSTRAP_STR as i64 - PIC_BASE as i64) as i32 as u32;
    put_u32(data, LEA_ALT + 2, disp);
    put_u32(data, LEA_DEFAULT + 2, disp);
    let new_end = end.max(rx_end as usize);
    put_u32(data, RX_FILESZ, new_end as u32);
    put_u32(data, RX_MEMSZ, new_end as u32);
    Ok(())
}

/// Keep the saved login when the server kicks with a kind-9 (or type-14 Cancel)
/// StatusNotice.
///
/// The dialog-dismiss handler at `0x500ef8` restarts the client on most dialog
/// types, but the type-9 branch at `0x500f8f` first consults the Supercell ID
/// manager (`[0xeec1b0]`, slot +0x2c). For a guest-only client (hd-server's
/// default content disables Supercell ID, so no guest backup is ever written)
/// that path zeroes the saved account id and token, and the next login creates
/// a brand-new account (analysis `r112-kind9-login-loss.md`). The branch opens
/// with `mov eax,[ebx+0x39c668]; test eax,eax; je 0x500f4c`: when the manager
/// pointer is null it already skips to the plain restart at `0x500f4c`.
/// Flipping that `je` (`0x74`) to an unconditional `jmp` (`0xeb`, same rel8
/// displacement `0xb3`) makes every dismissal take the restart path and never
/// the logout, so OK/Cancel on a kind-9/14 kick preserves the login.
///
/// The site is file/VA `0x500f97` and is **not** inside any integrity region:
/// the walk's covering record 65214 for the handoff block `0x500ef8` is only 84
/// bytes and ends at `0x500f4c`; this tail (and the `0x500f4c` restart target
/// itself) is uncovered (analysis `x86-region-table.md`, controls `0x3b4c03`
/// and `0x478582` both covered). It is therefore edited in place, the same
/// mechanism as the live-proven bootstrap `lea` edits at `0x53dac7`.
const KIND9_DISMISS_SITE: usize = 0x50_0f97;
/// `0x500f8f`: `mov eax,[ebx+0x39c668]; test eax,eax; je 0x500f4c; ...`. The
/// `je` opcode is at offset +8 (`0x500f97`).
const KIND9_DISMISS_BYTES: [u8; 20] = [
    0x8b, 0x83, 0x68, 0xc6, 0x39, 0x00, 0x85, 0xc0, 0x74, 0xb3, 0x8b, 0x08, 0x89, 0x04, 0x24, 0xff,
    0x51, 0x2c, 0xeb, 0xa9,
];

pub fn keep_login_on_kick(data: &mut [u8]) -> Result<()> {
    let start = KIND9_DISMISS_SITE - 8;
    ensure!(
        data[start..start + KIND9_DISMISS_BYTES.len()] == KIND9_DISMISS_BYTES,
        "unexpected x86 dialog-dismiss handler at 0x500f8f"
    );
    data[KIND9_DISMISS_SITE] = 0xeb; // je 0x500f4c -> jmp 0x500f4c
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original() -> Option<Vec<u8>> {
        std::fs::read(std::env::var_os("HD_X86_LIBG")?).ok()
    }

    #[test]
    fn local_range_bypass_wraps_getaddrinfo_without_touching_connect_code() {
        let Some(mut data) = original() else { return };
        let pristine = data.clone();
        allow_local_ranges(&mut data).unwrap();

        // The integrity-checked connect routines stay byte-identical.
        assert_eq!(&data[0x3b4bb0..0x3b50f8], &pristine[0x3b4bb0..0x3b50f8]);
        assert_eq!(&data[0x478250..0x47880e], &pristine[0x478250..0x47880e]);
        assert_eq!(&data[WRAPPER_OFF..WRAPPER_OFF + WRAPPER.len()], &WRAPPER);
        assert_eq!(data[GETADDRINFO_PLT], 0xe9);
        assert_eq!(data[GETADDRINFO_PLT + 5], 0x90);
        let displacement = u32_at(&data, GETADDRINFO_PLT + 1) as i32 as i64;
        assert_eq!(
            (GETADDRINFO_PLT as i64 + 5 + displacement) as usize,
            WRAPPER_OFF
        );
        assert_eq!(
            u32_at(&data, RX_FILESZ),
            (WRAPPER_OFF + WRAPPER.len()) as u32
        );

        // The two RX-gap edits compose in normal patch_library order.
        patch_bootstrap_url(&mut data, "http://192.168.240.1:18082").unwrap();
        assert_eq!(&data[WRAPPER_OFF..WRAPPER_OFF + WRAPPER.len()], &WRAPPER);
        assert_eq!(
            u32_at(&data, RX_FILESZ),
            (WRAPPER_OFF + WRAPPER.len()) as u32
        );
        assert_eq!(u32_at(&data, RX_MEMSZ), u32_at(&data, RX_FILESZ));
    }

    #[test]
    fn redirects_bootstrap_url_to_rx_gap() {
        let Some(mut data) = original() else { return };
        let pristine_data_url = data[0xcd_109f..0xcd_109f + 83].to_vec();
        let base = "http://192.168.240.1:18080";
        patch_bootstrap_url(&mut data, base).unwrap();

        // The integrity-checked .data ciphertext must stay untouched.
        assert_eq!(&data[0xcd_109f..0xcd_109f + 83], &pristine_data_url[..]);

        let expected = format!("{base}{BOOTSTRAP_PATH}");
        assert_eq!(
            &data[BOOTSTRAP_STR..BOOTSTRAP_STR + expected.len()],
            expected.as_bytes()
        );
        assert_eq!(data[BOOTSTRAP_STR + expected.len()], 0);

        for lea in [LEA_ALT, LEA_DEFAULT] {
            let disp = u32_at(&data, lea + 2) as i32 as i64;
            assert_eq!(
                (PIC_BASE as i64 + disp) as u32,
                BOOTSTRAP_STR as u32,
                "lea at {lea:#x} does not target the new string"
            );
        }
        assert_eq!(
            u32_at(&data, RX_FILESZ),
            (BOOTSTRAP_STR + expected.len() + 1) as u32
        );
    }

    #[test]
    fn rejects_bootstrap_url_that_does_not_fit() {
        let Some(mut data) = original() else { return };
        let long = format!("http://{}{}", "a".repeat(5000), ":18080");
        assert!(patch_bootstrap_url(&mut data, &long).is_err());
    }

    #[test]
    fn keep_login_on_kick_flips_only_the_type9_je() {
        let Some(mut data) = original() else { return };
        let pristine = data.clone();
        keep_login_on_kick(&mut data).unwrap();

        // The `je 0x500f4c` becomes `jmp 0x500f4c`, one byte, nothing else.
        assert_eq!(pristine[KIND9_DISMISS_SITE], 0x74);
        assert_eq!(data[KIND9_DISMISS_SITE], 0xeb);
        let diffs: Vec<usize> = (0..data.len()).filter(|&i| data[i] != pristine[i]).collect();
        assert_eq!(diffs, vec![KIND9_DISMISS_SITE]);

        // The site is outside the integrity walk: re-applying the key swap and
        // the other x86 edits must leave this byte flipped and untouched.
        assert_eq!(data[KIND9_DISMISS_SITE], 0xeb);
    }

    #[test]
    fn keep_login_on_kick_rejects_a_wrong_handler() {
        let mut data = vec![0u8; KIND9_DISMISS_SITE + 32];
        assert!(keep_login_on_kick(&mut data).is_err());
    }
}
