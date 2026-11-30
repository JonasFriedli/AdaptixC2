import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Packer - byte stream compatible with src_beacon/beacon/Packer.cpp.
 *
 * Uplink (agent -> teamserver) is written BIG-endian, like the C++ Packer.
 * Downlink (teamserver -> agent) is read LITTLE-endian, like the Go PackArray.
 */
final class Packer {

	private byte[] buf;
	private int len;
	private int pos;

	Packer() {
		this.buf = new byte[4096];
		this.len = 0;
		this.pos = 0;
	}

	Packer(byte[] data) {
		this.buf = data;
		this.len = data.length;
		this.pos = 0;
	}

	int size() {
		return this.len;
	}

	int remaining() {
		return this.len - this.pos;
	}

	int position() {
		return this.pos;
	}

	byte[] toByteArray() {
		byte[] out = new byte[this.len];
		System.arraycopy(this.buf, 0, out, 0, this.len);
		return out;
	}

	void clear() {
		this.len = 0;
		this.pos = 0;
	}

	/// WRITE (BIG-endian)

	private void ensure(int n) {
		if (this.len + n <= this.buf.length) return;
		int cap = this.buf.length == 0 ? 4096 : this.buf.length;
		while (cap < this.len + n) cap *= 2;
		byte[] nb = new byte[cap];
		System.arraycopy(this.buf, 0, nb, 0, this.len);
		this.buf = nb;
	}

	void put8(int v) {
		ensure(1);
		this.buf[this.len++] = (byte) (v & 0xFF);
	}

	void put16(int v) {
		ensure(2);
		this.buf[this.len++] = (byte) ((v >> 8) & 0xFF);
		this.buf[this.len++] = (byte) (v & 0xFF);
	}

	void put32(long v) {
		ensure(4);
		this.buf[this.len++] = (byte) ((v >> 24) & 0xFF);
		this.buf[this.len++] = (byte) ((v >> 16) & 0xFF);
		this.buf[this.len++] = (byte) ((v >> 8) & 0xFF);
		this.buf[this.len++] = (byte) (v & 0xFF);
	}

	void put64(long v) {
		ensure(8);
		for (int i = 7; i >= 0; i--) this.buf[this.len++] = (byte) ((v >> (8 * i)) & 0xFF);
	}

	/** array token: BIG-endian length + raw bytes */
	void putBytes(byte[] data) {
		if (data == null) {
			put32(0);
			return;
		}
		put32(data.length);
		if (data.length > 0) {
			ensure(data.length);
			System.arraycopy(data, 0, this.buf, this.len, data.length);
			this.len += data.length;
		}
	}

	/** PackStringA: length without trailing NUL */
	void putString(String s) {
		if (s == null) s = "";
		putBytes(s.getBytes(StandardCharsets.UTF_8));
	}

	/** PackFlatBytes: raw, no length prefix */
	void putFlat(byte[] data) {
		if (data == null || data.length == 0) return;
		ensure(data.length);
		System.arraycopy(data, 0, this.buf, this.len, data.length);
		this.len += data.length;
	}

	/** BIG-endian in-place patch (Packer::Set32) */
	void set32(int at, long v) {
		this.buf[at + 0] = (byte) ((v >> 24) & 0xFF);
		this.buf[at + 1] = (byte) ((v >> 16) & 0xFF);
		this.buf[at + 2] = (byte) ((v >> 8) & 0xFF);
		this.buf[at + 3] = (byte) (v & 0xFF);
	}

	/// READ (LITTLE-endian, teamserver -> agent)

	int read8() {
		if (this.len - this.pos < 1) return 0;
		return this.buf[this.pos++] & 0xFF;
	}

	int read16() {
		if (this.len - this.pos < 2) return 0;
		int v = (this.buf[this.pos] & 0xFF) | ((this.buf[this.pos + 1] & 0xFF) << 8);
		this.pos += 2;
		return v;
	}

	long read32() {
		if (this.len - this.pos < 4) return 0;
		long v = (this.buf[this.pos] & 0xFFL)
				| ((this.buf[this.pos + 1] & 0xFFL) << 8)
				| ((this.buf[this.pos + 2] & 0xFFL) << 16)
				| ((this.buf[this.pos + 3] & 0xFFL) << 24);
		this.pos += 4;
		return v;
	}

	long read64() {
		if (this.len - this.pos < 8) return 0;
		long v = 0;
		for (int i = 0; i < 8; i++) v |= (this.buf[this.pos + i] & 0xFFL) << (8 * i);
		this.pos += 8;
		return v;
	}

	/** UnpackBytes: LITTLE-endian length + raw bytes; null when empty/truncated */
	byte[] readBytes() {
		long n = read32();
		if (n <= 0 || this.len - this.pos < n) return null;
		byte[] out = new byte[(int) n];
		System.arraycopy(this.buf, this.pos, out, 0, (int) n);
		this.pos += (int) n;
		return out;
	}

	/** UnpackString: bytes with trailing NULs trimmed */
	String readString() {
		byte[] b = readBytes();
		if (b == null) return "";
		int end = b.length;
		while (end > 0 && b[end - 1] == 0) end--;
		return new String(b, 0, end, StandardCharsets.UTF_8);
	}

	/// HELPERS

	static byte[] concat(byte[] a, byte[] b) {
		ByteArrayOutputStream out = new ByteArrayOutputStream(a.length + b.length);
		out.write(a, 0, a.length);
		out.write(b, 0, b.length);
		return out.toByteArray();
	}

	static byte[] le32(long v) {
		return new byte[]{(byte) (v & 0xFF), (byte) ((v >> 8) & 0xFF), (byte) ((v >> 16) & 0xFF), (byte) ((v >> 24) & 0xFF)};
	}
}
