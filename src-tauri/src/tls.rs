use crate::store::{err, Res};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose as K,
};
use std::{
    path::Path,
    ptr::{null, null_mut},
    sync::Arc,
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::{
    rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig},
    TlsAcceptor,
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};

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
pub struct Ca {
    pub der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}
impl Ca {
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
            return Ok(Self { der, issuer });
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
        Ok(Self {
            der,
            issuer: Issuer::new(p, key),
        })
    }
    pub fn acceptor(&self, host: &str) -> Res<TlsAcceptor> {
        let mut p = CertificateParams::new(vec![host.into()]).map_err(err)?;
        p.distinguished_name.push(DnType::CommonName, host);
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
        Ok(TlsAcceptor::from(Arc::new(conf)))
    }
}
