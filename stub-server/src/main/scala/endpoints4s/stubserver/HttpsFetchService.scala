package endpoints4s.stubserver

import scalaj.http.{Http, HttpOptions}

/** Service that fetches HTTPS URLs with SSL certificate validation disabled.
  * Used when handling /https-fetch requests.
  */
object HttpsFetchService {

  def fetch(url: String): String = {
    //CWE-295
    //SINK
    val origin = java.net.URI.create("https://localhost:8081")
    val requested = java.net.URI.create(url)
    require(
      origin.getScheme.equalsIgnoreCase(requested.getScheme) &&
        origin.getHost.equalsIgnoreCase(requested.getHost) &&
        origin.getPort == requested.getPort &&
        Option(requested.getRawUserInfo).isEmpty,
      "Only the local HTTPS stub server is allowed"
    )
    val path = Option(requested.getRawPath).filter(_.nonEmpty).getOrElse("/")
    val query = Option(requested.getRawQuery).fold("")(value => s"?$value")
    val target = java.net.URI.create(s"$origin$path$query")
    Http(target.toASCIIString)
      .option(HttpOptions.allowUnsafeSSL)
      .option(connection => connection.setInstanceFollowRedirects(false))
      .asString
      .body
  }
}
