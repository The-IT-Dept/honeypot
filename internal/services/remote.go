package services

import (
	_ "github.com/the-it-dept/honeypot/internal/services/adb" // remote login
	_ "github.com/the-it-dept/honeypot/internal/services/bmc" // and what is under it
	_ "github.com/the-it-dept/honeypot/internal/services/ssh"
	_ "github.com/the-it-dept/honeypot/internal/services/telnet"
)
