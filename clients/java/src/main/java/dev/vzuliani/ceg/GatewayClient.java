package dev.vzuliani.ceg;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;

/** Minimal client for the Cloud Event Gateway HTTP API (SigV4-signed). */
public final class GatewayClient {
  private static final Pattern DOCUMENT_ID = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");

  private final URI baseUrl;
  private final SigV4Signer signer;
  private final HttpClient http;

  public GatewayClient(URI baseUrl, SigV4Signer signer) {
    if (!"https".equals(baseUrl.getScheme())) {
      throw new IllegalArgumentException("the gateway URL must use https");
    }
    this.baseUrl = baseUrl;
    this.signer = signer;
    this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  }

  public record Response(int status, String body) {}

  public Response submit(String json) throws IOException, InterruptedException {
    return send("POST", URI.create(baseUrl + "/documents"), json.getBytes(StandardCharsets.UTF_8), "application/json");
  }

  public Response status(String documentId) throws IOException, InterruptedException {
    if (!DOCUMENT_ID.matcher(documentId).matches()) {
      throw new IllegalArgumentException("invalid document id");
    }
    return send("GET", URI.create(baseUrl + "/documents/" + documentId), new byte[0], null);
  }

  private Response send(String method, URI uri, byte[] body, String contentType)
      throws IOException, InterruptedException {
    Map<String, String> headers = signer.sign(method, uri, body, contentType, SigV4Signer.nowUtc());
    HttpRequest.Builder req =
        HttpRequest.newBuilder(uri)
            .timeout(Duration.ofSeconds(15))
            .method(method, body.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
    headers.forEach(req::header);
    HttpResponse<String> resp = http.send(req.build(), HttpResponse.BodyHandlers.ofString());
    return new Response(resp.statusCode(), resp.body());
  }

  /** Usage: java -jar ceg-client.jar <api-url> submit <file.json> | status <document-id> */
  public static void main(String[] args) throws Exception {
    if (args.length != 3) {
      System.err.println("usage: <api-url> submit <file.json> | <api-url> status <document-id>");
      System.exit(2);
    }
    String region = System.getenv().getOrDefault("AWS_REGION", "us-east-1");
    GatewayClient client =
        new GatewayClient(URI.create(args[0]), new SigV4Signer(Credentials.fromEnvironment(), region, "execute-api"));
    Response r =
        switch (args[1]) {
          case "submit" -> client.submit(Files.readString(Path.of(args[2])));
          case "status" -> client.status(args[2]);
          default -> throw new IllegalArgumentException("unknown command " + args[1]);
        };
    System.out.println(r.status() + " " + r.body());
    System.exit(r.status() < 300 ? 0 : 1);
  }
}
