import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Profile - agent configuration, mirrors src_beacon/beacon/AgentConfig.cpp.
 *
 * Wire layout (produced by PluginAgent.GenerateProfiles):
 *   [4B LE profileSize][profileSize bytes RC4(cryptParams)][16 bytes encryptKey]
 * After RC4 decryption the stream is little-endian (Go PackArray):
 *   int agentWatermark, int killDate, int workingTime, int sleep, int jitter, int listenerType
 * followed by the per-protocol tail.
 */
final class Profile {

	/// common
	int agentType;
	int killDate;
	int workingTime;
	int sleepDelay;
	int jitterDelay;
	/** the 6th profile int: the listener's own watermark (4B prefix of the smb/tcp beat) */
	int listenerWatermark;
	int listenerType;
	byte[] encryptKey;
	/** decrypted profile stream, kept for the two-pass dns parse */
	private byte[] plain;

	/// http
	boolean useSsl;
	String[] servers = new String[0];
	int[] ports = new int[0];
	String httpMethod = "POST";
	String[] uris = new String[0];
	String parameter = "SESSION";
	String[] userAgents = new String[0];
	String httpHeaders = "";
	int ansPreSize;
	int ansSize;
	String[] hostHeaders = new String[0];
	int rotationMode;
	int proxyType;
	String proxyHost = "";
	int proxyPort;
	String proxyUsername = "";
	String proxyPassword = "";

	/// smb / tcp
	String pipeName = "";
	String prepend = "";
	int tcpPort;

	/// dns
	String dnsDomain = "";
	String dnsResolvers = "";
	String dnsDohResolvers = "";
	String dnsQtype = "A";
	int dnsPktSize = 1024;
	int dnsLabelSize = 48;
	int dnsTtl = 60;
	int burstEnabled;
	int burstSleep;
	int burstJitter;
	int dnsMode;
	String dnsUserAgent = "";

	/** The agent watermark of this extender (config.yaml -> agent_watermark).
	 *  Overridden from the third "adaptix.dat" line, so every extender can
	 *  ship its own id while sharing this source. */
	static long AGENT_WATERMARK = 0xbe4c0149L;

	/** accept "0a11ce4a" and "0x0a11ce4a"; empty or malformed keeps the default */
	static void setWatermark(String value) {
		if (value == null) return;
		String v = value.trim();
		if (v.startsWith("0x") || v.startsWith("0X")) v = v.substring(2);
		if (v.length() == 0) return;
		try {
			AGENT_WATERMARK = Long.parseUnsignedLong(v, 16);
		} catch (NumberFormatException ignored) {}
	}

	/** 1=http, 2=smb, 3=tcp, 4=dns (value stored in the profile as listener_type) */
	int protocol() {
		return this.listenerType;
	}

	static Profile fromEscaped(String escaped, int protocolHint) {
		return new Profile(unescape(escaped), protocolHint);
	}

	static Profile load(byte[] raw, int protocolHint) {
		return new Profile(raw, protocolHint);
	}

	private Profile(byte[] raw, int protocolHint) {
		if (raw == null || raw.length < 20) throw new IllegalArgumentException("profile too short");

		Packer p = new Packer(raw);
		int profileSize = (int) p.read32();
		if (profileSize <= 0 || 4 + profileSize + 16 > raw.length) throw new IllegalArgumentException("bad profile size");

		byte[] crypt = new byte[profileSize];
		System.arraycopy(raw, 4, crypt, 0, profileSize);
		this.encryptKey = new byte[16];
		System.arraycopy(raw, 4 + profileSize, this.encryptKey, 0, 16);

		this.plain = Crypt.rc4(this.encryptKey, crypt);
		Packer in = new Packer(this.plain);

		/// the http/smb/tcp profiles start with the six common ints; the dns profile
		/// of this extender starts directly with its own tail -> detect by watermark
		long first = in.read32();
		boolean header = first == AGENT_WATERMARK;
		this.agentType = (int) first;

		if (header) {
			this.killDate = (int) in.read32();
			this.workingTime = (int) in.read32();
			this.sleepDelay = (int) in.read32();
			this.jitterDelay = (int) in.read32();
			// PluginAgent.GenerateProfiles packs the listener watermark here, not the protocol id
			this.listenerWatermark = (int) in.read32();
		}
		else {
			this.sleepDelay = 1;
		}
		this.listenerType = protocolHint != 0 ? protocolHint : Transport.HTTP;

		switch (this.listenerType) {
			case Transport.HTTP:  readHttp(in);  break;
			case Transport.SMB:   this.pipeName = in.readString(); break;
			case Transport.TCP:   this.prepend = in.readString(); this.tcpPort = (int) in.read32(); break;
			case Transport.DNS:   readDns(header ? in : new Packer(this.plain)); break;
			default: throw new IllegalArgumentException("unknown listener type " + this.listenerType);
		}
	}

	private void readHttp(Packer in) {
		this.useSsl = in.read8() != 0;

		int count = (int) in.read32();
		this.servers = new String[Math.max(count, 0)];
		this.ports = new int[Math.max(count, 0)];
		for (int i = 0; i < count; i++) {
			this.servers[i] = in.readString();
			this.ports[i] = (int) in.read32();
		}

		this.httpMethod = in.readString();
		if (this.httpMethod.isEmpty()) this.httpMethod = "POST";

		count = (int) in.read32();
		this.uris = new String[Math.max(count, 0)];
		for (int i = 0; i < count; i++) this.uris[i] = in.readString();
		if (this.uris.length == 0) this.uris = new String[]{"/"};

		this.parameter = in.readString();
		if (this.parameter.isEmpty()) this.parameter = "SESSION";

		count = (int) in.read32();
		List<String> ua = new ArrayList<>();
		for (int i = 0; i < count; i++) ua.add(in.readString());
		this.userAgents = ua.toArray(new String[0]);

		this.httpHeaders = in.readString();
		this.ansPreSize = (int) in.read32();
		this.ansSize = (int) in.read32() + this.ansPreSize;

		count = (int) in.read32();
		List<String> hh = new ArrayList<>();
		for (int i = 0; i < count; i++) hh.add(in.readString());
		this.hostHeaders = hh.toArray(new String[0]);

		this.rotationMode = (int) in.read32();
		this.proxyType = (int) in.read32();
		this.proxyHost = in.readString();
		this.proxyPort = (int) in.read32();
		this.proxyUsername = in.readString();
		this.proxyPassword = in.readString();
	}

	private void readDns(Packer in) {
		this.dnsDomain = in.readString();
		this.dnsResolvers = in.readString();
		this.dnsDohResolvers = in.readString();
		this.dnsQtype = in.readString();
		if (this.dnsQtype.isEmpty()) this.dnsQtype = "A";
		this.dnsPktSize = (int) in.read32();
		this.dnsLabelSize = (int) in.read32();
		this.dnsTtl = (int) in.read32();
		this.burstEnabled = (int) in.read32();
		this.burstSleep = (int) in.read32();
		this.burstJitter = (int) in.read32();
		this.dnsMode = (int) in.read32();
		this.dnsUserAgent = in.readString();
	}

	/** "\xNN" escapes -> bytes (same decoder as unescapeString in the Go extender) */
	static byte[] unescape(String s) {
		byte[] src = s.getBytes(StandardCharsets.US_ASCII);
		byte[] out = new byte[src.length];
		int n = 0;
		for (int i = 0; i < src.length; ) {
			if (i + 3 < src.length + 1 && src[i] == '\\' && i + 3 < src.length + 1 && src[i + 1] == 'x') {
				int hi = Character.digit(src[i + 2], 16);
				int lo = i + 3 < src.length ? Character.digit(src[i + 3], 16) : -1;
				if (hi >= 0 && lo >= 0) {
					out[n++] = (byte) ((hi << 4) | lo);
					i += 4;
					continue;
				}
			}
			out[n++] = src[i++];
		}
		byte[] exact = new byte[n];
		System.arraycopy(out, 0, exact, 0, n);
		return exact;
	}
}
