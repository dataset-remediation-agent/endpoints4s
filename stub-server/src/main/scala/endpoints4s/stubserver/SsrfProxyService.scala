package endpoints4s.stubserver

import org.apache.pekko.http.scaladsl.Http
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, Uri}

import scala.concurrent.Future
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  // List only the external/upstream origins this application is expected to fetch.
  private val allowedOrigins = List(Uri("https://example.com"))
  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    //CWE-918
    //SINK
    val target = Try(Uri(url)).toOption.flatMap { requested =>
      allowedOrigins
        .find { origin =>
          origin.scheme == requested.scheme &&
          origin.authority == requested.authority &&
          origin.authority.host == requested.authority.host &&
          requested.effectivePort == origin.effectivePort &&
          requested.authority.userinfo.isEmpty
        }
        .map(origin => requested.withScheme(origin.scheme).withAuthority(origin.authority))
    }

    target match {
      case Some(uri) => Http().singleRequest(HttpRequest(uri = uri))
      case None      => Future.successful(HttpResponse(400, entity = "Invalid or disallowed URL"))
    }
  }
}
