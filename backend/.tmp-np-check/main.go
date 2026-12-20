package main

import (
	"fmt"

	"go-wind-iam/pkg/networkpolicy"
)

func main() {
	store := networkpolicy.NewConfigStore("D:/GoProject/go-wind-iam/backend/app/core/service/configs/authenticator.yaml")
	p, err := store.Load()
	fmt.Printf("load err=%v policy=%+v\n", err, p)
	fmt.Println("check ::1:", store.Check("::1"))
	fmt.Println("check 127.0.0.1:", store.Check("127.0.0.1"))
}
