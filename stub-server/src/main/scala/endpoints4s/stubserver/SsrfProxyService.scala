package endpoints4s.stubserver

import org.apache.pekko.http.scaladsl.Http
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, Uri}

import scala.concurrent.Future
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  // List only the trusted HTTPS origin that the stub server is intended to fetch from.
  private val allowedOrigins = List(Uri("https://example.com"))
  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    val destination = for {
      requested <- Try(Uri(url)).toOption
      origin <- allowedOrigins.find { allowed =>
        requested.scheme.equalsIgnoreCase(allowed.scheme) &&
        requested.authority.userinfo.isEmpty &&
        requested.authority.host.equalsIgnoreCase(allowed.authority.host) &&
        requested.effectivePort == allowed.effectivePort
      }
    } yield {
      val target = origin.withPath(requested.path)
      requested.rawQueryString.fold(target)(query => target.withRawQueryString(query))
    }

    destination match {
      case Some(target) =>
        // singleRequest returns redirect responses without following them.
        Http().singleRequest(HttpRequest(uri = target))
      case None =>
        Future.successful(HttpResponse(400, entity = "Invalid or disallowed url parameter"))
    }
  }
}
