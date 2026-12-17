// Command totpgen 依据 TOTP 密钥打印当前动态码，供本地 E2E 脚本取用。
//
// 用法：go run ./tools/totpgen <secret>，secret 可以是明文 base32，
// 也可以是 "enc:" 前缀的库内密文（自动解密）。
package main

import (
	"fmt"
	"os"

	"github.com/pquerna/otp/totp"
	"github.com/tx7do/go-utils/crypto"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: totpgen <secret>")
		os.Exit(1)
	}

	// 库内密钥以 enc: 密文存储，解密前必须先装好全局 encryptor
	if key := os.Getenv("ENCRYPTION_KEY"); key != "" {
		if err := crypto.InitGlobalEncryptor(key, true); err != nil {
			fmt.Fprintln(os.Stderr, "init encryptor:", err)
			os.Exit(1)
		}
	}

	secret, err := crypto.DecryptIfNeeded(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "decrypt:", err)
		os.Exit(1)
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate:", err)
		os.Exit(1)
	}

	fmt.Println(code)
}
