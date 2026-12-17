package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	key := []byte("f51d66a73d8a0927")
	plain := []byte(os.Args[1])
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	for i := 0; i < pad; i++ {
		plain = append(plain, byte(pad))
	}
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(b, key).CryptBlocks(out, plain)
	fmt.Print(base64.StdEncoding.EncodeToString(out))
}
