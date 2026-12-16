"""Java, Kotlin and JVM server-config detectors (synthetic sources only)."""

from shorcheck.codescan import detect_file, scan_code
from shorcheck.codescan.hits import CIPHER, HASH, JWT, KEX, PQ, SIG, TLS
from shorcheck.codescan.source import code_kind, language

JAVA = """\
package com.example;

import java.security.*;
import javax.crypto.*;

public class Crypto {
    // KeyPairGenerator.getInstance("DSA") in a comment is ignored
    KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }
    byte[] agree(PrivateKey k, PublicKey p) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(k);
        ka.doPhase(p, true);
        return ka.generateSecret();
    }
    Signature sig() throws Exception { return Signature.getInstance("SHA1withRSA"); }
    Cipher wrap() throws Exception { return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }
    Cipher ecb() throws Exception { return Cipher.getInstance("AES"); }
    Cipher gcm() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
    Cipher old() throws Exception { return Cipher.getInstance("DESede/CBC/PKCS5Padding"); }
    MessageDigest md() throws Exception { return MessageDigest.getInstance("MD5"); }
    MessageDigest ok() throws Exception { return MessageDigest.getInstance("SHA-256"); }
    void tls(javax.net.ssl.SSLSocket s) throws Exception {
        javax.net.ssl.SSLContext.getInstance("TLSv1");
        javax.net.ssl.SSLContext.getInstance("TLS");
        s.setEnabledProtocols(new String[] {"TLSv1.1", "TLSv1.2"});
    }
    KEM kem() throws Exception { return KEM.getInstance("ML-KEM"); }
    String token() {
        return Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact();
    }
    Algorithm a = Algorithm.ECDSA256(pub, priv);
    Object unsigned = Jwts.parser().setSigningKey(k).parseClaimsJwt(tok);
}
"""

KOTLIN = """\
import java.security.KeyPairGenerator
import okhttp3.ConnectionSpec
import okhttp3.TlsVersion

fun keys() = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
val x = KeyPairGenerator.getInstance("X25519")
val spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
    .tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_0)
    .build()
val alg = JWSAlgorithm.ES256
val enc = JWEAlgorithm.RSA_OAEP_256
val gen = MLDSAKeyPairGenerator()
val ec = ECKeyPairGenerator()
fun digest(b: ByteArray) = DigestUtils.sha1Hex(b)
"""


def _hits(path, text):
    hits, err = detect_file(path, text, language(path))
    assert err is None
    return hits


def _by(hits):
    return {(h.rule_id, h.algorithm) for h in hits}


def test_language_mapping():
    assert language("src/main/java/A.java") == "java"
    assert language("app/src/main/kotlin/A.kt") == "kotlin"
    assert language("build.gradle.kts") == "kotlin"
    assert language("src/main/scala/A.scala") == "scala"


def test_java_detectors():
    hits = _hits("src/main/java/com/example/Crypto.java", JAVA)
    got = _by(hits)
    assert (SIG, "RSA") in got
    assert (KEX, "ECDH") in got
    assert (SIG, "RSA signature") in got and (HASH, "SHA-1") in got  # SHA1withRSA: both
    assert (KEX, "RSA encryption (key transport)") in got
    assert (CIPHER, "AES in ECB mode") in got  # bare "AES" is ECB
    assert (CIPHER, "3DES") in got
    assert (HASH, "MD5") in got
    assert (TLS, "TLS 1.0") in got and (TLS, "TLS 1.1") in got
    assert (PQ, "ML-KEM") in got
    assert (SIG, "JWT RS256 (RSA signature)") in got
    assert (SIG, "JWT ES256 (ECDSA signature)") in got
    assert any(h.rule_id == JWT for h in hits)
    # not flagged: AES/GCM, SHA-256, SSLContext "TLS", the commented-out DSA
    assert not any("DSA" == h.algorithm for h in hits)
    lines = {h.line for h in hits}
    assert (
        JAVA.splitlines().index(
            '    Cipher gcm() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }'
        )
        + 1
        not in lines
    )
    assert all(len(h.snippet) <= 130 for h in hits)


def test_kotlin_detectors():
    got = _by(_hits("app/src/main/kotlin/Keys.kt", KOTLIN))
    assert (SIG, "Ed25519") in got
    assert (KEX, "X25519") in got
    assert (TLS, "TLS 1.0") in got
    assert (TLS, "TLS 1.2") not in got
    assert (SIG, "JWT ES256 (ECDSA signature)") in got
    assert (KEX, "JWE RSA-OAEP-256 (RSA key transport)") in got
    assert (PQ, "ML-DSA") in got
    assert (SIG, "EC key (ECDSA or ECDH)") in got
    assert (HASH, "SHA-1") in got


def test_spring_and_tomcat_config():
    props = (
        "server.ssl.enabled-protocols=TLSv1,TLSv1.1,TLSv1.2\n"
        "server.ssl.ciphers=TLS_RSA_WITH_AES_128_CBC_SHA,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n"
        "# server.ssl.enabled-protocols=SSLv3\n"
    )
    got = _by(_hits("src/main/resources/application.properties", props))
    assert (TLS, "TLS 1.0, TLS 1.1") in got
    assert (KEX, "TLS_RSA_* suites (static RSA key exchange)") in got
    assert not any("SSL 3.0" in a for _, a in got)

    yml = "server:\n  ssl:\n    enabled-protocols: TLSv1.2,TLSv1.3\n    ciphers: TLS_ECDHE_RSA_WITH_RC4_128_SHA\n"
    got = _by(_hits("src/main/resources/application.yml", yml))
    assert not any(r == TLS for r, _ in got)
    assert (CIPHER, "TLS_ECDHE_RSA_WITH_RC4_128_SHA") in got

    xml = '<Connector port="8443" SSLEnabled="true" sslEnabledProtocols="TLSv1,TLSv1.2" />\n'
    assert (TLS, "TLS 1.0") in _by(_hits("conf/server.xml", xml))

    # a YAML file that merely mentions "protocols" for something else is not read as TLS config
    assert _hits("deploy/values.yaml", "protocols: [http, grpc]\n") == []


def test_maven_layout_tests_are_test_code_and_target_is_skipped(tmp_path):
    repo = tmp_path / "svc"
    main = repo / "src/main/java/com/example"
    test = repo / "src/test/java/com/example"
    target = repo / "target/classes"
    for d in (main, test, target):
        d.mkdir(parents=True)
    (main / "Keys.java").write_text('class K { Object k = KeyPairGenerator.getInstance("RSA"); }\n')
    (test / "KeysTest.java").write_text(
        'class T { Object k = MessageDigest.getInstance("MD5"); }\n'
    )
    (target / "Gen.java").write_text('class G { Object c = Cipher.getInstance("DES"); }\n')
    result = scan_code([str(repo)])
    by_path = {f.properties["path"]: f for f in result.findings}
    assert "src/main/java/com/example/Keys.java" in by_path
    assert by_path["src/test/java/com/example/KeysTest.java"].properties["test_code"]
    assert not any(p.startswith("target/") for p in by_path)
    repo_asset = next(a for a in result.assets if a.type.value == "repository")
    assert repo_asset.properties["files_by_language"].get("java") == 2


def test_checks_for_none_and_enum_mappings_are_not_findings():
    src = (
        "if (Jwts.SIG.NONE.getId().equalsIgnoreCase(id)) { throw new Error(); }\n"
        "boolean bad = alg == SignatureAlgorithm.NONE;\n"
        "val v = if (ok) TlsVersion.forJavaName(s) else TlsVersion.SSL_3_0\n"
    )
    assert _hits("src/main/java/Check.java", src) == []
    multi = "spec.tlsVersions(\n    TlsVersion.TLS_1_2,\n    TlsVersion.TLS_1_0,\n)\n"
    assert {h.algorithm for h in _hits("src/main/kotlin/Spec.kt", multi)} == {"TLS 1.0"}


def test_test_file_names():
    assert code_kind("okhttp/src/main/kotlin/okhttp3/ConnectionSpec.kt") == "production"
    assert code_kind("core/src/test/groovy/FooSpec.groovy") == "test"
    assert code_kind("app/src/main/kotlin/CryptoTest.kt") == "test"
    assert code_kind("core/src/main/java/FooIT.java") == "test"
    assert code_kind("core/src/main/java/Contest.java") == "production"
    assert code_kind("core/src/main/java/Latest.java") == "production"
