module github.com/malivvan/tunnel

go 1.27.3

require (
	github.com/malivvan/binco v0.0.0
	github.com/malivvan/client v0.0.0
	github.com/malivvan/crypto v0.0.0
	github.com/malivvan/http v1.0.0
	github.com/malivvan/tls v1.0.0
)

require (
	github.com/andybalholm/brotli v1.2.2 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/klauspost/compress v1.19.2 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace (
	github.com/malivvan/binco => ../binco
	github.com/malivvan/client => ../client
	github.com/malivvan/crypto => ../crypto
	github.com/malivvan/http => ../http
	github.com/malivvan/tls => ../tls
)
