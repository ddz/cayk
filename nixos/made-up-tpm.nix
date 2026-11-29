# For the tests: a machine with a software TPM (swtpm) whose
# endorsement key a made-up maker has certified, as a real maker does
# at the factory. Without that certificate `cayk host request` has
# nothing to give an authority, and a TPM in a test has none of its
# own.
{ pkgs, ... }:
let
  # The maker's authority. Its key is in the Nix store, which is no
  # place for a key that matters.
  maker = pkgs.runCommand "cayk-test-tpm-maker" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=Made-up TPM Maker" -days 36500 \
      -keyout $out/maker.key -out $out/maker.pem
  '';
in
{
  # What an authority is told to trust with --tpm-ca.
  environment.etc."cayk/tpm-maker.pem".source = "${maker}/maker.pem";

  virtualisation.tpm.enable = true;
  # Before the machine starts, the maker certifies the TPM's ECC
  # endorsement key, made from the TCG's standard template, and the
  # certificate goes where a TPM keeps it.
  virtualisation.tpm.provisioning = ''
    # Once: the TPM keeps what it is given when the machine is
    # started again.
    if ! tpm2_nvreadpublic 0x01c0000a >/dev/null 2>&1; then
      work=$(${pkgs.coreutils}/bin/mktemp -d)
      tpm2_createek -G ecc -c "$work/ek.ctx" -u "$work/ek.pem" -f pem
      ${pkgs.openssl}/bin/openssl x509 -new -force_pubkey "$work/ek.pem" \
        -subj "/CN=Made-up TPM" -set_serial 1 -days 3650 \
        -CA ${maker}/maker.pem -CAkey ${maker}/maker.key \
        -outform DER -out "$work/ek.der"
      tpm2_nvdefine 0x01c0000a -C o \
        -s "$(${pkgs.coreutils}/bin/stat -c %s "$work/ek.der")" \
        -a "ownerwrite|ownerread|authread|no_da"
      tpm2_nvwrite 0x01c0000a -C o -i "$work/ek.der"
      ${pkgs.coreutils}/bin/rm -r "$work"
    fi
    tpm2_flushcontext -t
  '';
}
