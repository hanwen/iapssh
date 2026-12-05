// Command iapssh connects to Google Compute Engine VMs through
// Identity-Aware Proxy TCP forwarding, without gcloud.
//
//	iapssh login -client-secrets client_secret.json   # or: iapssh login -gcloud
//	iapssh tunnel -project P -zone Z -instance VM [-port 22]   # stdio, for ProxyCommand
//	iapssh ssh -project P -zone Z [ssh args...] [user@]VM [command]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  iapssh login  [-client-secrets FILE | -client-id ID -client-secret SECRET | -gcloud]
  iapssh tunnel -project P -zone Z -instance VM [-port 22]
  iapssh ssh    -project P -zone Z [--] [ssh args...] [user@]VM [command...]

-project and -zone default to $IAPSSH_PROJECT and $IAPSSH_ZONE.
Run "iapssh <command> -h" for the flags of a command.
`)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("iapssh: ")
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "login":
		err = loginMain(args)
	case "tunnel":
		err = tunnelMain(args)
	case "ssh":
		err = sshMain(args)
	default:
		usage()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		log.Fatal(err)
	}
}

func loginMain(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	secrets := fs.String("client-secrets", "", "client secrets JSON downloaded from the Cloud Console (Desktop app OAuth client)")
	id := fs.String("client-id", "", "OAuth client ID")
	secret := fs.String("client-secret", "", "OAuth client secret")
	creds := fs.String("credentials", defaultCredentialsPath(), "where to store the credentials")
	noBrowser := fs.Bool("no-browser", false, "don't try to open a browser")
	useGcloud := fs.Bool("gcloud", false, "log in with gcloud's public OAuth client instead of your own (the consent screen will say \"Google Cloud SDK\")")
	fs.Parse(args)

	if *useGcloud {
		if *secrets != "" || *id != "" {
			return errors.New("-gcloud conflicts with -client-secrets and -client-id")
		}
		fmt.Fprintln(os.Stderr, "Warning: using gcloud's OAuth client. Google may disable this client ID\n"+
			"for non-gcloud use at any time; prefer your own Desktop app client.")
		*id, *secret = gcloudClientID, gcloudClientSecret
	}
	if *secrets != "" {
		var err error
		if *id, *secret, err = readClientSecrets(*secrets); err != nil {
			return err
		}
	}
	if *id == "" {
		return errors.New("need -client-secrets, -client-id or -gcloud")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	c, err := login(ctx, *id, *secret, *noBrowser)
	if err != nil {
		return err
	}
	if err := saveCredentials(*creds, c); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Credentials saved to %s\n", *creds)
	return nil
}

type commonFlags struct {
	project, zone, iface, creds string
	verbose                     bool
}

func (c *commonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.project, "project", os.Getenv("IAPSSH_PROJECT"), "GCP project ID")
	fs.StringVar(&c.zone, "zone", os.Getenv("IAPSSH_ZONE"), "zone of the instance")
	fs.StringVar(&c.iface, "interface", "nic0", "network interface of the instance")
	fs.StringVar(&c.creds, "credentials", defaultCredentialsPath(), "credentials file written by \"iapssh login\"")
	fs.BoolVar(&c.verbose, "v", false, "log tunnel events to stderr")
}

func (c *commonFlags) check() error {
	if c.project == "" || c.zone == "" {
		return errors.New("-project and -zone are required")
	}
	return nil
}

func tunnelMain(args []string) error {
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	var c commonFlags
	c.register(fs)
	instance := fs.String("instance", "", "instance name")
	port := fs.Int("port", 22, "port on the instance")
	fs.Parse(args)
	if err := c.check(); err != nil {
		return err
	}
	if *instance == "" {
		return errors.New("-instance is required")
	}

	ctx := context.Background()
	ts, err := loadTokenSource(ctx, c.creds)
	if err != nil {
		return err
	}
	t := &tunnel{
		baseURL: defaultTunnelURL,
		target: target{
			Project:   c.project,
			Zone:      c.zone,
			Instance:  *instance,
			Interface: c.iface,
			Port:      *port,
		},
		ts:      ts,
		verbose: c.verbose,
	}
	return t.Run(ctx, os.Stdin, os.Stdout)
}

// shellQuote quotes s for /bin/sh, and escapes '%' for ssh's token expansion.
func shellQuote(s string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sshMain(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	var c commonFlags
	c.register(fs)
	sshBin := fs.String("ssh", "ssh", "ssh binary to run")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: iapssh ssh [flags] [--] [ssh args...] [user@]instance [command...]\n\nRemaining arguments are passed to ssh; put \"--\" before them if they start\nwith ssh options (e.g. -- -L 8080:localhost:80 vm). Use ssh -p for ports other than 22.\n\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if err := c.check(); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		os.Exit(2)
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	// %h and %p are expanded by ssh to the destination host and port.
	proxy := []string{
		shellQuote(self), "tunnel",
		"-project", shellQuote(c.project),
		"-zone", shellQuote(c.zone),
		"-interface", shellQuote(c.iface),
		"-credentials", shellQuote(c.creds),
		"-instance", "%h", "-port", "%p",
	}
	if c.verbose {
		proxy = append(proxy, "-v")
	}
	sshArgs := append([]string{
		"-o", "ProxyCommand=" + strings.Join(proxy, " "),
	}, fs.Args()...)

	cmd := exec.Command(*sshBin, sshArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// ssh handles ^C itself (it is in the same process group).
	signal.Ignore(os.Interrupt)
	return cmd.Run()
}
