![siren](./aux/logo.png)

Keep client-side encrypted secrets in [Doppler](https://doppler.com).

`siren` encrypts each secret locally with [age](https://age-encryption.org) using a **post-quantum hybrid recipient key (ML-KEM-768 + X25519)** and stores just the ciphertext in Doppler.

*This is an opinionated, single-purpose tool built on the Doppler API, not a replacement for the Doppler CLI.*

## Build

```sh
go build -o siren .
```

## Use

```sh
export DOPPLER_TOKEN=dp.pt....          # personal or service-account token

# run once per shell (or in ~/.zshrc / ~/.bashrc); this wraps the `siren` binary
# in a siren() function that allows for streamlined and obfuscated keyfile
# passwords in the env.
eval "$(./siren shell-init)"            

# e.g. see what secrets you have already for a service
> siren secrets list --project service1 --config dev_personal

# unlock Alice in the env (only type the keyfile password once)
siren unlock alice

# store a new key for Alice
> siren secrets set SIREN_API_KEY - alice <<< 'api-secret-yo' \
  --project service1 --config dev_personal

# fetch it
> siren secrets get SIREN_API_KEY \
  --project service1 --config dev_personal
api-secret-yo
```

Secret names: upper-case letters, digits and `_`, starting with a letter, matching the Doppler convention.

![screen](./aux/screen.png)

## Keys and passwords

- A **recipient** is a post-quantum `age` hybrid key pair, created the first time
  you name it. The public key (`age1pq1...`) encrypts. The private key decrypts and
  is stored locally, encrypted with a password you choose.
- Encrypting only needs the public key, so `set` asks for a password only when
  it creates a recipient.
- Values stored in Doppler are **never** password-encrypted. siren refuses to
  encrypt to non-PQ keys, and only decrypts with the hybrid identity, so
  scrypt- or X25519-wrapped values are rejected.

This is [age](https://age-encryption.org) compatible, i.e. the following recipients will work with `siren`:

```sh
age-keygen | age -p -a -o ~/.siren/recipients/bob.key.age && \
age -d ~/.siren/recipients/bob.key.age | age-keygen -y > ~/.siren/recipients/bob.pub
```

## Password caching

A program can't change its parent shell's environment, so caching works through
the shell function from `siren shell-init` (or, one-off, `eval "$(siren unlock
alice)"`):

- `~/.siren/sessions/<sid>`: a random 128-byte pad (hex, mode 0600).
- `SIREN_SESSION=<sid>` and `cached_<sid>_<recipient>=<hex>` in the shell
  environment: the password, _null_-padded to 128 bytes, XOR'd with a keystream
  derived from the pad and the recipient name.

Neither half alone reveals the password, but note,  this is obfuscation, not
encryption. `siren lock` deletes the pad and unsets the variables.

## Notes and caveats

- This works alongside the [doppler](https://github.com/DopplerHQ/cli) cli, no conflict.
- Doppler can't use encrypted values: secret references, syncs/integrations and
  `doppler run` all see ciphertext. Apps must decrypt them with siren or age.
- Doppler may share notes across a project's configs. siren checks that a value
  really is age ciphertext rather than trusting the note alone.
- No key backup or rotation yet. Lose `recipients/<name>.key.age` or its password
  and the secrets encrypted to it are gone.

## Tests

`go test ./...` runs against an in-process stub of the Doppler API. No account
is needed and nothing is written outside temp dirs.
