import java.io.ByteArrayOutputStream;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Crypt - crypto/压缩 helpers matching src_beacon/beacon/Crypt.cpp and DnsCodec.cpp.
 *
 * RC4 with the 16-byte session key is used in both directions;
 * zlib (miniz on the C side) is used only by the DNS transport.
 */
final class Crypt {

	private Crypt() {}

	/** RC4, symmetric: same call for encrypt and decrypt (Crypt.cpp EncryptRC4/DecryptRC4) */
	static byte[] rc4(byte[] key, byte[] data) {
		int[] s = new int[256];
		for (int i = 0; i < 256; i++) s[i] = i;

		int j = 0;
		for (int i = 0; i < 256; i++) {
			j = (j + s[i] + (key[i % key.length] & 0xFF)) & 0xFF;
			int t = s[i];
			s[i] = s[j];
			s[j] = t;
		}

		byte[] out = new byte[data.length];
		int x = 0, y = 0;
		for (int n = 0; n < data.length; n++) {
			x = (x + 1) & 0xFF;
			y = (y + s[x]) & 0xFF;
			int t = s[x];
			s[x] = s[y];
			s[y] = t;
			out[n] = (byte) (data[n] ^ s[(s[x] + s[y]) & 0xFF]);
		}
		return out;
	}

	/** miniz compress2 (zlib format, Z_BEST_COMPRESSION) */
	static byte[] deflate(byte[] src) {
		Deflater d = new Deflater(Deflater.BEST_COMPRESSION);
		d.setInput(src);
		d.finish();
		ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, src.length / 2));
		byte[] tmp = new byte[4096];
		while (!d.finished()) {
			int n = d.deflate(tmp);
			if (n == 0) break;
			out.write(tmp, 0, n);
		}
		d.end();
		return out.toByteArray();
	}

	/** miniz uncompress; returns null when the stream does not decode to expectedLen */
	static byte[] inflate(byte[] src, int expectedLen) {
		Inflater inf = new Inflater();
		inf.setInput(src);
		byte[] out = new byte[expectedLen > 0 ? expectedLen : 4096];
		int total = 0;
		try {
			while (!inf.finished()) {
				int n = inf.inflate(out, total, out.length - total);
				if (n == 0) {
					if (inf.needsInput() || inf.needsDictionary()) break;
					byte[] bigger = new byte[out.length * 2];
					System.arraycopy(out, 0, bigger, 0, total);
					out = bigger;
					continue;
				}
				total += n;
				if (total == out.length && !inf.finished()) {
					byte[] bigger = new byte[out.length * 2];
					System.arraycopy(out, 0, bigger, 0, total);
					out = bigger;
				}
			}
		} catch (Exception e) {
			return null;
		} finally {
			inf.end();
		}
		if (expectedLen > 0 && total != expectedLen) return null;
		byte[] exact = new byte[total];
		System.arraycopy(out, 0, exact, 0, total);
		return exact;
	}
}
