package dev.vzuliani.ceg;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import org.junit.Test;

public class SigV4SignerTest {
  private static final Path VECTORS = Path.of(System.getProperty("vectors", "../../contracts/sigv4-vectors.json"));

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> vectors() throws Exception {
    Map<String, Object> root = (Map<String, Object>) MiniJson.parse(Files.readString(VECTORS));
    return (List<Map<String, Object>>) root.get("vectors");
  }

  private static Map<String, String> sign(Map<String, Object> v, String body) {
    Credentials creds =
        new Credentials((String) v.get("access_key"), (String) v.get("secret_key"), (String) v.get("session_token"));
    SigV4Signer signer = new SigV4Signer(creds, (String) v.get("region"), (String) v.get("service"));
    ZonedDateTime when =
        ZonedDateTime.parse((String) v.get("amz_date"), DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmssX"))
            .withZoneSameInstant(ZoneOffset.UTC);
    return signer.sign(
        (String) v.get("method"),
        URI.create((String) v.get("url")),
        body.getBytes(StandardCharsets.UTF_8),
        (String) v.get("content_type"),
        when);
  }

  @Test
  public void matchesBotocoreForEveryVector() throws Exception {
    List<Map<String, Object>> all = vectors();
    assertTrue("expected at least 3 vectors", all.size() >= 3);
    for (Map<String, Object> v : all) {
      Map<String, String> headers = sign(v, (String) v.get("body"));
      assertEquals((String) v.get("name"), v.get("expected_authorization"), headers.get("authorization"));
      assertEquals(v.get("amz_date"), headers.get("x-amz-date"));
    }
  }

  @Test
  public void tamperedBodyChangesSignature() throws Exception {
    Map<String, Object> v = vectors().get(0);
    Map<String, String> headers = sign(v, v.get("body") + " ");
    assertNotEquals(v.get("expected_authorization"), headers.get("authorization"));
  }

  @Test
  public void sessionTokenIsSentOnlyWhenPresent() throws Exception {
    for (Map<String, Object> v : vectors()) {
      Map<String, String> headers = sign(v, (String) v.get("body"));
      assertEquals(v.get("session_token") != null, headers.containsKey("x-amz-security-token"));
      assertFalse("host is set by the HTTP client", headers.containsKey("host"));
    }
  }

  @Test
  public void encodesReservedCharacters() {
    assertEquals("a%20b%2Fc~d", SigV4Signer.encode("a b/c~d"));
    assertEquals("/ops/a%2520b", SigV4Signer.canonicalPath(URI.create("https://h/ops/a%20b")));
    assertEquals("a=1&b=2", SigV4Signer.canonicalQuery(URI.create("https://h/x?b=2&a=1")));
    assertEquals("h:8443", SigV4Signer.hostHeader(URI.create("https://h:8443/x")));
  }

  @Test
  public void credentialsNeverPrintSecrets() {
    Credentials c = new Credentials("AKIDEXAMPLE", "very-secret-value", "token-value");
    assertFalse(c.toString().contains("very-secret-value"));
    assertFalse(c.toString().contains("token-value"));
    assertThrows(IllegalArgumentException.class, () -> new Credentials("", "x", null));
  }

  @Test
  public void clientRejectsPlainHttpAndBadIds() {
    SigV4Signer signer = new SigV4Signer(new Credentials("AKID", "s", null), "us-east-1", "execute-api");
    assertThrows(IllegalArgumentException.class, () -> new GatewayClient(URI.create("http://example.test"), signer));
    GatewayClient client = new GatewayClient(URI.create("https://example.test"), signer);
    assertThrows(IllegalArgumentException.class, () -> client.status("../admin"));
  }
}
