module github.com/krakenkey/probe

go 1.26

toolchain go1.26.12

// Go 1.26.12 moved P-384 ahead of X25519 in the default curve order and
// added a P-384 key share to the default ClientHello. Keep the browser-like
// order so scans report what a typical client negotiates.
godebug tlsdemote256ecc=0

require gopkg.in/yaml.v3 v3.0.1
