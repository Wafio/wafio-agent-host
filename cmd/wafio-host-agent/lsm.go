package main

import (
	"errors"
	"os"
	"os/exec"

	"github.com/spf13/cobra"

	"github.com/wafio/wafio-agent-host/internal/agent"
)

var lsmEnvFile string

var lsmCmd = &cobra.Command{
	Use:   "lsm",
	Short: "Switch BPF-LSM denial of Kill policies on or off for this host",
	Long: `With BPF-LSM denial on, a Kill policy also fails the operation (exec, open,
connect, module load, bpf) before it takes effect; the kill still follows.
The dashboard turns it on and off while the agent runs; these commands set what
the host does on its own.

  enable   add bpf to the kernel's LSM list at boot (GRUB) when it is missing,
           and set ` + agent.EnvLSMDeny + `=1; then reboot, or restart the agent
           when the kernel already runs BPF-LSM
  disable  set ` + agent.EnvLSMDeny + `=0, which the dashboard cannot override,
           restart the agent and remove the GRUB setting
  status   show the kernel's LSM list, the GRUB setting and ` + agent.EnvLSMDeny,
}

func lsmBoot() agent.LSMBoot {
	return agent.LSMBoot{
		LSMList:  "/sys/kernel/security/lsm",
		Grub:     "/etc/default/grub",
		EnvFile:  lsmEnvFile,
		Unit:     "wafio-host-agent.service",
		LookPath: exec.LookPath,
		Run: func(name string, args ...string) error {
			cmd := exec.Command(name, args...)
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			return cmd.Run()
		},
	}
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	return nil
}

func init() {
	lsmCmd.PersistentFlags().StringVar(&lsmEnvFile, "env-file", "/etc/wafio/host-agent.env", "the agent's environment file")
	lsmCmd.AddCommand(
		&cobra.Command{Use: "enable", Short: "Turn BPF-LSM denial on", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			return lsmBoot().Enable(cmd.OutOrStdout())
		}},
		&cobra.Command{Use: "disable", Short: "Turn BPF-LSM denial off", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(); err != nil {
				return err
			}
			return lsmBoot().Disable(cmd.OutOrStdout())
		}},
		&cobra.Command{Use: "status", Short: "Show the BPF-LSM settings", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			return lsmBoot().Status(cmd.OutOrStdout())
		}},
	)
	rootCmd.AddCommand(lsmCmd)
}
