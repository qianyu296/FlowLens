use crate::store::{err, Res};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose as K,
};
use std::{
    collections::HashMap,
    path::Path,
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
    time::Instant,
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::{
    rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig},
    TlsAcceptor,
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

const CACHE_TTL_SECS: u64 = 24 * 3600;
const CACHE_MAX_ENTRIES: usize = 512;
const ERROR_CANCELLED: i32 = 1223;

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64 + 31);
    for (i, word) in h.iter().enumerate() {
        for (j, byte) in word.to_be_bytes().iter().enumerate() {
            if i > 0 || j > 0 {
                out.push(':');
            }
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02X}");
        }
    }
    out
}

fn protect(input: &[u8], encrypt: bool) -> Res<Vec<u8>> {
    let a = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut _,
    };
    let mut b = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI owns the output allocation and binds the key to this Windows user.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &a,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut b,
            )
        } else {
            CryptUnprotectData(
                &a,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut b,
            )
        };
        if ok == 0 {
            return Err(err(std::io::Error::last_os_error()));
        }
        let result = std::slice::from_raw_parts(b.pbData, b.cbData as usize).to_vec();
        LocalFree(b.pbData.cast());
        Ok(result)
    }
}

fn open_root_store() -> Res<HCERTSTORE> {
    let name: Vec<u16> = "ROOT\0".encode_utf16().collect();
    let store = unsafe { CertOpenSystemStoreW(0, name.as_ptr()) };
    if store.is_null() {
        return Err(err(std::io::Error::last_os_error()));
    }
    Ok(store)
}

pub struct Ca {
    pub der: Vec<u8>,
    pub fingerprint: String,
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<HashMap<String, (Instant, TlsAcceptor)>>,
}

impl Ca {
    pub fn exists(dir: &Path) -> bool {
        dir.join("debug-ca.dpapi").exists()
    }

    pub fn load(dir: &Path) -> Res<Self> {
        let file = dir.join("debug-ca.dpapi");
        if file.exists() {
            let bytes = protect(&std::fs::read(file).map_err(err)?, false)?;
            let (der, pem): (Vec<u8>, String) = serde_json::from_slice(&bytes).map_err(err)?;
            let issuer = Issuer::from_ca_cert_der(
                &der.as_slice().into(),
                KeyPair::from_pem(&pem).map_err(err)?,
            )
            .map_err(err)?;
            let fingerprint = sha256_hex(&der);
            return Ok(Self {
                der,
                fingerprint,
                issuer,
                cache: Mutex::new(HashMap::new()),
            });
        }
        let key = KeyPair::generate().map_err(err)?;
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "FlowLens Local Debug CA");
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![K::KeyCertSign, K::DigitalSignature];
        p.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        p.not_after = p.not_before + Duration::days(730);
        let der = p.self_signed(&key).map_err(err)?.der().to_vec();
        let data = serde_json::to_vec(&(&der, key.serialize_pem())).map_err(err)?;
        std::fs::write(&file, protect(&data, true)?).map_err(err)?;
        let fingerprint = sha256_hex(&der);
        Ok(Self {
            der,
            fingerprint,
            issuer: Issuer::new(p, key),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn acceptor(&self, host: &str) -> Res<TlsAcceptor> {
        let key_host = host.to_ascii_lowercase();
        {
            let cache = self.cache.lock().unwrap();
            if let Some((created, acceptor)) = cache.get(&key_host) {
                if created.elapsed().as_secs() < CACHE_TTL_SECS {
                    return Ok(acceptor.clone());
                }
            }
        }
        let mut p = CertificateParams::new(vec![key_host.clone()]).map_err(err)?;
        p.distinguished_name.push(DnType::CommonName, &key_host);
        p.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        p.not_after = p.not_before + Duration::days(7);
        let key = KeyPair::generate().map_err(err)?;
        let leaf = p.signed_by(&key, &self.issuer).map_err(err)?;
        let mut conf = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .map_err(err)?;
        conf.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(conf));
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_MAX_ENTRIES {
            cache.retain(|_, (created, _)| created.elapsed().as_secs() < CACHE_TTL_SECS);
            if cache.len() >= CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key_host, (Instant::now(), acceptor.clone()));
        Ok(acceptor)
    }

    pub fn is_installed(&self) -> bool {
        let Ok(store) = open_root_store() else {
            return false;
        };
        let mut found = false;
        unsafe {
            let mut prev = null();
            loop {
                let ctx = CertEnumCertificatesInStore(store, prev);
                if ctx.is_null() {
                    break;
                }
                let encoded =
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
                if encoded == self.der.as_slice() {
                    found = true;
                    CertFreeCertificateContext(ctx);
                    break;
                }
                prev = ctx;
            }
            CertCloseStore(store, 0);
        }
        found
    }

    pub fn install(&self) -> Res<()> {
        let store = open_root_store()?;
        let ok = unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                self.der.as_ptr(),
                self.der.len() as u32,
                CERT_STORE_ADD_REPLACE_EXISTING,
                null_mut(),
            )
        };
        unsafe {
            CertCloseStore(store, 0);
        }
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_CANCELLED) {
                return Err("已取消安装证书".into());
            }
            return Err(format!("安装证书失败 · {e}"));
        }
        Ok(())
    }

    pub fn uninstall(&self) -> Res<()> {
        let store = open_root_store()?;
        let mut result = Ok(());
        unsafe {
            let mut prev = null();
            loop {
                let ctx = CertEnumCertificatesInStore(store, prev);
                if ctx.is_null() {
                    break;
                }
                let encoded =
                    std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
                if encoded == self.der.as_slice() {
                    // CertDeleteCertificateFromStore always frees ctx.
                    if CertDeleteCertificateFromStore(ctx) == 0 {
                        let e = std::io::Error::last_os_error();
                        result = if e.raw_os_error() == Some(ERROR_CANCELLED) {
                            Err("已取消移除证书".into())
                        } else {
                            Err(format!("移除证书失败 · {e}"))
                        };
                    }
                    break;
                }
                prev = ctx;
            }
            CertCloseStore(store, 0);
        }
        result
    }
}

