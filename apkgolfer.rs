#!/usr/bin/env cargo

---
[package]
edition = "2024"
[dependencies]
ecdsa = { version = "0.17", default-features = false, features = ["std"] }
der = { version = "0.8.0", default-features = false }
p224 = { version = "0.14.0-rc.15", default-features = false, features = ["ecdsa", "pkcs8"] }
sha2 = { version = "0.11", default-features = false }
spki = { version = "0.8.0", default-features = false}
x509-cert = { path = "../formats/x509-cert", default-features = false }
zip = { version = "9.10", default-features = false, features = ["deflate"] }
---

// run with `cargo +nightly -Zscript apkgolfer.rs input.apk signed.apk`

fn main() {
	use std::io::Read as _;
	use std::io::Write as _;

	let mut args = std::env::args_os();
	let in_path = args.nth(1).unwrap();
	let out_path = args.next().unwrap();
	{
		let manifest_bytes = &mut vec![];
		zip::ZipArchive::new(std::fs::File::open(in_path).unwrap())
			.unwrap()
			.by_name("AndroidManifest.xml").unwrap()
			.read_to_end(manifest_bytes).unwrap();
		// or let manifest_bytes = &std::fs::read("AndroidManifestBinary.xml").unwrap();
		let out_f = std::fs::File::create("unsigned.apk").unwrap();
		let mut out_zip = zip::ZipWriter::new(out_f);
		let opts = zip::write::SimpleFileOptions::default().compression_level(Some(264));
		out_zip.start_file("AndroidManifest.xml", opts).unwrap();
		out_zip.write_all(manifest_bytes).unwrap();
		out_zip.finish().unwrap()
			.flush().unwrap();
	}
	{
		let signed = sign(&std::fs::read("unsigned.apk").unwrap());
		std::fs::write(&out_path, &signed).unwrap();
		println!("{}: {} bytes", out_path.display(), signed.len());
	}
}

fn sign(apk: &[u8]) -> Vec<u8> {
	use der::Encode as _;
	use der::asn1::{BitString, UtcTime};
	use p224::ecdsa::signature::hazmat::PrehashSigner as _;
	use p224::ecdsa::{Signature, SigningKey};
	use sha2::{Digest as _, Sha256};
	use spki::{AlgorithmIdentifierOwned, EncodePublicKey as _, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfo};
	use x509_cert::certificate::{Certificate, TbsCertificate};

	const EOCD_SIZE: usize = 22;
	const EOCD_CD_OFFSET: usize = 16;
	const SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
	const V2_BLOCK_ID: u32 = 0x7109_871a;
	const ECDSA_WITH_SHA256: u32 = 0x0201;
	const CHUNK_SIZE: usize = 1 << 20;
	const CHUNK_PREFIX: u8 = 0xa5;
	const ROOT_PREFIX: u8 = 0x5a;

	fn lp(data: &[u8]) -> Vec<u8> {[
		&(data.len() as u32).to_le_bytes()[..],
		data
	].concat()}

	fn lp64(data: &[u8]) -> Vec<u8> {[
		&(data.len() as u64).to_le_bytes()[..],
		data
	].concat()}

	fn content_digest(entries: &[u8], cd: &[u8], eocd: &[u8]) -> [u8; 32] {
		let chunks: Vec<_> = [entries, cd, eocd].into_iter()
			.flat_map(|s| s.chunks(CHUNK_SIZE)).map(|chunk| Sha256::new()
			.chain_update([CHUNK_PREFIX])
			.chain_update((chunk.len() as u32).to_le_bytes())
			.chain_update(chunk).finalize()).collect();
		let mut root = Sha256::new().chain_update([ROOT_PREFIX])
			.chain_update((chunks.len() as u32).to_le_bytes());
		for chunk in &chunks {root.update(chunk)}
		root.finalize().into()
	}

	let archive = zip::ZipArchive::new(std::io::Cursor::new(apk)).unwrap();
	let cd = archive.central_directory_start() as usize;
	let eocd = apk.len() - EOCD_SIZE - archive.comment().len();
	let (entries, cd, mut eocd) = (
		&apk[..cd],
		&apk[cd..eocd],
		apk[eocd..].to_vec()
	);

	let key = SigningKey::from_slice(&[0x93, 0x87, 0x8a, 0x62, 0xff, 0x94, 0x18, 0x42, 0x31, 0xa7, 0x82, 0x2d, 0xef, 0x95, 0xee, 0x09, 0x4f, 0x34, 0xb5, 0x2b, 0x1d, 0xbe, 0x57, 0x0c, 0x15, 0xac, 0x16, 0xc8]).unwrap();
	let verifying_key = key.verifying_key();
	let public_key = verifying_key.to_public_key_der().unwrap();

	let cert = Certificate {
		tbs_certificate: TbsCertificate {
			version: Default::default(),
			serial_number: 0u8.into(),
			signature: AlgorithmIdentifierOwned {
				oid: [0_u8][..].try_into().unwrap(),
				parameters: None
			},
			issuer: Default::default(),
			validity: UtcTime::from_unix_duration(std::time::Duration::from_secs(946684800))
				.map(|x| x.into()).map(|x| x509_cert::time::Validity::new(x, x)).unwrap(),
			subject: Default::default(),
			subject_public_key_info: SubjectPublicKeyInfo {
				algorithm: public_key.decode_msg::<SubjectPublicKeyInfoOwned>().unwrap().algorithm,
				subject_public_key: BitString::from_bytes(verifying_key.to_sec1_point(true).as_bytes()).unwrap(),
			},
			issuer_unique_id: None,
			subject_unique_id: None,
			extensions: None,
		},
		signature_algorithm: AlgorithmIdentifierOwned {
			oid: [0_u8][..].try_into().unwrap(),
			parameters: None
		},
		signature: BitString::from_bytes(&[]).unwrap(),
	}.to_der().unwrap();

	let signed_data = [lp(&lp(&[&ECDSA_WITH_SHA256.to_le_bytes()[..], &lp(&content_digest(entries, cd, &eocd))].concat())), lp(&lp(&cert)), lp(&[])].concat();
	let signature: Signature = key.sign_prehash(&Sha256::digest(&signed_data)).unwrap();
	let pair = lp64(&[&V2_BLOCK_ID.to_le_bytes()[..], &lp(&lp(&[lp(&signed_data), lp(&lp(&[&ECDSA_WITH_SHA256.to_le_bytes()[..], &lp(signature.normalize_s().to_der().as_bytes())].concat())), lp(public_key.as_bytes())].concat()))].concat());
	let size = (pair.len() as u64 + 8 + SIG_BLOCK_MAGIC.len() as u64).to_le_bytes();
	let block = [&size[..], &pair, &size, SIG_BLOCK_MAGIC].concat();
	eocd[EOCD_CD_OFFSET..][..4].copy_from_slice(&((entries.len() + block.len()) as u32).to_le_bytes());

	[entries, &block, cd, &eocd].concat()
}
