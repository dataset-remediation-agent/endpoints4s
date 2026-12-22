package endpoints4s.stubserver

import java.net.{InetAddress, InetSocketAddress, UnknownHostException}
import org.apache.pekko.http.scaladsl.{ClientTransport, Http}
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, StatusCodes, Uri}
import org.apache.pekko.http.scaladsl.settings.ConnectionPoolSettings

import scala.concurrent.Future
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    def rejected = Future.successful(
      HttpResponse(StatusCodes.BadRequest, entity = "Expected a public HTTP or HTTPS URL")
    )

    def isPublic(address: InetAddress): Boolean = {
      val bytes = address.getAddress.map(_ & 0xff)
      if (bytes.length == 4) {
        val a = bytes(0)
        val b = bytes(1)
        val c = bytes(2)
        // The JVM represents IPv4-mapped IPv6 addresses as IPv4 addresses.
        !(address.isAnyLocalAddress || address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress ||
          a == 0 || a >= 224 || (a == 100 && b >= 64 && b <= 127) ||
          (a == 192 && b == 0 && (c == 0 || c == 2)) || (a == 192 && b == 88 && c == 99) ||
          (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
          (a == 203 && b == 0 && c == 113))
      } else {
        // Only global unicast space; exclude transition and special-purpose prefixes.
        (bytes(0) & 0xe0) == 0x20 &&
        !(bytes(0) == 0x20 && (bytes(1) == 2 || (bytes(1) == 1 &&
          (bytes(2) <= 1 || (bytes(2) == 0x0d && bytes(3) == 0xb8))))) &&
        !(bytes(0) == 0x3f && bytes(1) == 0xff && (bytes(2) & 0xf0) == 0) &&
        !(bytes(0) == 0x3f && bytes(1) == 0xff)
      }
    }

    Try(Uri(url)).toOption match {
      case Some(target)
          if Set("http", "https").contains(target.scheme) &&
            target.authority.host.address.nonEmpty && target.authority.userinfo.isEmpty &&
            target.effectivePort > 0 && target.effectivePort <= 65535 =>
        implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher
        val dnsDispatcher = system.dispatchers.lookup("pekko.actor.default-blocking-io-dispatcher")
        Future {
          try InetAddress.getAllByName(target.authority.host.address)
          catch { case _: UnknownHostException => Array.empty[InetAddress] }
        }(dnsDispatcher).flatMap { addresses =>
          addresses.headOption.filter(_ => addresses.forall(isPublic)) match {
            case Some(address) =>
              // Pin the TCP destination while retaining the original HTTP host and TLS identity.
              val destination = new InetSocketAddress(address, target.effectivePort)
              val transport = ClientTransport.withCustomResolver((_, _) => Future.successful(destination))
              val settings = ConnectionPoolSettings(system).withTransport(transport)
              // Pekko singleRequest returns redirect responses without following them.
              Http().singleRequest(HttpRequest(uri = target), settings = settings)
            case None => rejected
          }
        }
      case _ => rejected
    }
  }
}
