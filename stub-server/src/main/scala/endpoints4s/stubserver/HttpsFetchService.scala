package endpoints4s.stubserver

import scalaj.http.{Http, HttpOptions}

/** Service that fetches HTTPS URLs with SSL certificate validation disabled.
  * Used when handling /https-fetch requests.
  */
object HttpsFetchService {

  def fetch(url: String): String = {
    //CWE-295
    //SINK
    val base = java.net.URI.create("https://localhost:8081")
    val requested = scala.util.Try(java.net.URI.create(url)).getOrElse {
      throw new IllegalArgumentException("Invalid HTTPS fetch URL")
    }
    require(
      base.getScheme.equalsIgnoreCase(requested.getScheme) &&
        base.getRawAuthority.equalsIgnoreCase(requested.getRawAuthority),
      "HTTPS fetch URL must target the local HTTPS stub server"
    )

    val path = Option(requested.getRawPath).filter(_.nonEmpty).getOrElse("/")
    val query = Option(requested.getRawQuery).fold("")(value => s"?$value")
    // Append only the parsed path and query so the destination authority stays fixed.
    val target = java.net.URI.create(s"$base$path$query")
    Http(target.toASCIIString)
      .option(HttpOptions.allowUnsafeSSL)
      .option(HttpOptions.followRedirects(false))
      .asString
      .body
  }
}
