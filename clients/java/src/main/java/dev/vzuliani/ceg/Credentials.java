package dev.vzuliani.ceg;

/** Temporary AWS credentials. Never logged; toString hides the secrets. */
public record Credentials(String accessKey, String secretKey, String sessionToken) {
  public Credentials {
    if (accessKey == null || accessKey.isBlank() || secretKey == null || secretKey.isBlank()) {
      throw new IllegalArgumentException("access key and secret key are required");
    }
  }

  /** Reads AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and optional AWS_SESSION_TOKEN. */
  public static Credentials fromEnvironment() {
    return new Credentials(
        System.getenv("AWS_ACCESS_KEY_ID"),
        System.getenv("AWS_SECRET_ACCESS_KEY"),
        System.getenv("AWS_SESSION_TOKEN"));
  }

  @Override
  public String toString() {
    return "Credentials[accessKey=" + accessKey.substring(0, Math.min(4, accessKey.length())) + "…]";
  }
}
