use getrandom::SysRng;
use lav_vrf::{
    InvalidProof, Lav128Packed, Output, ParameterSet, Proof, ProvingKey, PublicParams,
    VerifyingKey, hazmat::Lav128Compact, rand_core::UnwrapErr,
};
use std::{error::Error, fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn verify<P: ParameterSet>(dir: &Path, profile: &str) -> Result<()>
where
    for<'a> Proof<P>: TryFrom<&'a [u8], Error = InvalidProof>,
{
    let seed: [u8; 32] = fs::read(dir.join("setup"))?.as_slice().try_into()?;
    let setup = PublicParams::from_seed(&seed);
    let key = VerifyingKey::from_bytes(&setup, &fs::read(dir.join("key"))?)?;
    let output = Output::from_bytes(&fs::read(dir.join("output"))?)?;
    let proof = Proof::<P>::try_from(fs::read(dir.join(profile))?.as_slice())?;
    let mut msg = fs::read(dir.join("message"))?;
    key.verify(&msg, &output, &proof)?;
    msg.push(0);
    assert!(key.verify(&msg, &output, &proof).is_err());
    Ok(())
}

fn prove<P: ParameterSet>(
    dir: &Path,
    profile: &str,
    setup: &[u8; 32],
    secret: &[u8; 32],
    msg: &[u8],
) -> Result<(Vec<u8>, [u8; 128])>
where
    Proof<P>: AsRef<[u8]>,
{
    let key = ProvingKey::<P>::from_seed(&PublicParams::from_seed(setup), secret);
    let (output, proof) = key.prove_with_rng(&mut UnwrapErr(SysRng), msg)?;
    fs::write(dir.join(profile), proof.as_ref())?;
    Ok((key.verifying_key().to_bytes(), output.to_bytes()))
}

fn main() -> Result<()> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("expected exchange directory")?;
    let root = Path::new(&root);
    let input = root.join("go");
    verify::<Lav128Packed>(&input, "packed")?;
    verify::<Lav128Compact>(&input, "compact")?;

    let output = root.join("rust");
    fs::create_dir(&output)?;
    let mut setup = [0u8; 32];
    getrandom::fill(&mut setup)?;
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)?;
    let mut msg = [0u8; 75];
    getrandom::fill(&mut msg)?;
    let (key, value) = prove::<Lav128Packed>(&output, "packed", &setup, &secret, &msg)?;
    let compact = prove::<Lav128Compact>(&output, "compact", &setup, &secret, &msg)?;
    assert_eq!((&key, &value), (&compact.0, &compact.1));
    for (name, bytes) in [
        ("setup", setup.as_slice()),
        ("key", &key),
        ("message", &msg),
        ("output", &value),
    ] {
        fs::write(output.join(name), bytes)?;
    }
    Ok(())
}
