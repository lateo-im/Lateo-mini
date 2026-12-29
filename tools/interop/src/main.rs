use classic_mceliece_rust as cm;
use sntrup_kem::*;
use std::{env, fs};

fn main() {
    let a: Vec<String> = env::args().collect();
    let d = a[2].clone();
    let r = |f: &str| fs::read(format!("{d}/{f}")).unwrap();
    let w = |f: &str, b: &[u8]| fs::write(format!("{d}/{f}"), b).unwrap();
    match a[1].as_str() {
        "s-keygen" => {
            let (ek, dk) = Sntrup1277::generate_key(&mut rand::rng());
            w("pk", ek.as_ref());
            w("sk", dk.as_ref());
        }
        "s-enc" => {
            let ek = EncapsulationKey::<Sntrup1277Params>::try_from(&r("pk")[..]).unwrap();
            let (ct, ss) = ek.encapsulate(&mut rand::rng());
            w("ct", ct.as_ref());
            w("ss", ss.as_ref());
        }
        "s-dec" => {
            let dk = DecapsulationKey::<Sntrup1277Params>::try_from(&r("sk")[..]).unwrap();
            let ct = Ciphertext::<Sntrup1277Params>::try_from(&r("ct")[..]).unwrap();
            w("ss2", dk.decapsulate(&ct).as_ref());
        }
        "m-keygen" => {
            let (pk, sk) = cm::keypair_boxed(&mut rand08::thread_rng());
            w("pk", pk.as_array());
            w("sk", sk.as_array());
        }
        "m-enc" => {
            let b: Box<[u8; cm::CRYPTO_PUBLICKEYBYTES]> = r("pk").into_boxed_slice().try_into().unwrap();
            let (ct, ss) = cm::encapsulate_boxed(&cm::PublicKey::from(b), &mut rand08::thread_rng());
            w("ct", ct.as_array());
            w("ss", ss.as_array());
        }
        "m-dec" => {
            let b: Box<[u8; cm::CRYPTO_SECRETKEYBYTES]> = r("sk").into_boxed_slice().try_into().unwrap();
            let ct: [u8; cm::CRYPTO_CIPHERTEXTBYTES] = r("ct").try_into().unwrap();
            let ss = cm::decapsulate_boxed(&cm::Ciphertext::from(ct), &cm::SecretKey::from(b));
            w("ss2", ss.as_array());
        }
        _ => panic!("unknown command"),
    }
}
