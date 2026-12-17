package main

import (
	"context"
	"fmt"
	"os"

	iam "go-wind-iam/sdk/go/iam"
)

func main() {
	verifier, state := os.Getenv("PKCE_VERIFIER"), os.Getenv("STATE")
	code := os.Getenv("AUTH_CODE")

	c, err := iam.New(context.Background(), iam.Config{
		Issuer:       "http://localhost:7790",
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		RedirectURI:  "http://localhost:9999/callback",
		Scopes:       []string{"openid", "profile", "email"},
	})
	if err != nil {
		fmt.Println("NEW-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-1 discovery OK")

	if code == "" {
		url, err2 := c.AuthURLWithVerifier(state, verifier)
		if err2 != nil {
			fmt.Println("AUTHURL-ERR:", err2)
			os.Exit(1)
		}
		fmt.Println("STEP-1b authURL = " + url)
		os.Exit(0)
	}
	// 兑换
	tokens, err := c.Exchange(context.Background(), code, verifier)
	if err != nil {
		fmt.Println("EXCHANGE-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-2 exchange OK (has id_token:", tokens.IDToken != "", ")")

	claims, err := c.VerifyIDToken(context.Background(), tokens.IDToken)
	if err != nil {
		fmt.Println("VERIFY-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-3 verify OK: sub =", claims.Subject, "user =", claims.PreferredUsername, "roles =", claims.Roles)

	info, err := c.Userinfo(context.Background(), tokens.AccessToken)
	if err != nil {
		fmt.Println("USERINFO-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-4 userinfo OK: sub =", info.Sub)

	t2, err := c.Refresh(context.Background(), tokens.RefreshToken)
	if err != nil {
		fmt.Println("REFRESH-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-5 refresh OK (rotated:", t2.RefreshToken != tokens.RefreshToken, ")")

	// access_token 中间件语义验签
	atClaims, err := c.VerifyAccessToken(context.Background(), t2.AccessToken)
	if err != nil {
		fmt.Println("AT-VERIFY-ERR:", err)
		os.Exit(1)
	}
	fmt.Println("STEP-6 access-token verify OK: sub =", atClaims.Subject)
	fmt.Println("SDK-FLOW-ALL-OK")
}
