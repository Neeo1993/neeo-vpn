package antidpi

// These profiles target call setup only. Never apply generic STUN rules
// to browsers: other tabs can share the same executable and UDP ports.
func voiceProfiles(args []string, cfg Config) []string {
	if !cfg.Voice {
		return args
	}
	discord, telegram := false, false
	for _, s := range cfg.Services {
		if !s.Enabled {
			continue
		}
		switch s.ID {
		case "discord":
			discord = true
		case "telegram":
			telegram = true
		}
	}
	if !discord && !telegram {
		return args
	}
	// zapret2's STUN signature narrows the WinDivert filter to signaling.
	args = append(args, "--wf-raw-part=outbound and udp and udp.PayloadLength>=20 and udp.Payload32[1]=0x2112A442 and udp.Payload[0]<0x40")
	if discord {
		const ports = "19294-19344,50000-50100"
		const voice = "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6"
		args[0] = "--wf-tcp-out=443,2053,2083,2087,2096,8443"
		args[1] = "--wf-udp-out=443," + ports
		args = append(args,
			"--applist=dc:Discord.exe,DiscordPTB.exe,DiscordCanary.exe",
			"--applist=webcall:chrome.exe,msedge.exe,firefox.exe",
			"--filter-udp="+ports, "--filter-applist=dc", "--filter-l7=discord,stun",
			"--payload=discord_ip_discovery,stun", voice, "--new",
			"--filter-udp="+ports, "--filter-applist=webcall", "--filter-l7=discord",
			"--payload=discord_ip_discovery", voice, "--new",
			"--filter-tcp=443,2053,2083,2087,2096,8443", "--filter-applist=dc,webcall",
			"--filter-l7=tls", "--hostlist-domains=discord.media", "--payload=tls_client_hello",
			"--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google", "--new")
	}
	if telegram {
		args = append(args, "--applist=tg:Telegram.exe", "--filter-applist=tg", "--filter-udp=*",
			"--filter-l7=stun", "--payload=stun", "--lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=2", "--new")
	}
	return args
}
