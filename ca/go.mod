module github.com/ddz/cayk/ca

go 1.26.0

require (
	github.com/ddz/cayk/host v0.0.0
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/go-piv/piv-go/v2 v2.6.0
	golang.org/x/crypto v0.59.0
	golang.org/x/term v0.48.0
)

require (
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/ddz/cayk/host => ../host
