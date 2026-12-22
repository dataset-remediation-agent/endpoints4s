package endpoints4s.stubserver

import java.net.{Inet4Address, Inet6Address, InetAddress, UnknownHostException}

import org.apache.pekko.actor.ActorSystem
import org.apache.pekko.http.scaladsl.ClientTransport
import org.apache.pekko.http.scaladsl.model.StatusCodes
import org.apache.pekko.http.scaladsl.Http
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse}
import org.apache.pekko.http.scaladsl.model.Uri
import org.apache.pekko.http.scaladsl.settings.{ClientConnectionSettings, ConnectionPoolSettings}
import org.apache.pekko.stream.scaladsl.Flow
import org.apache.pekko.util.ByteString

import scala.concurrent.Future
import scala.concurrent.blocking
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    //CWE-918
    //SINK
    implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher
    def rejected: Future[HttpResponse] =
      Future.successful(HttpResponse(StatusCodes.BadRequest, entity = "Expected a public HTTP or HTTPS URL"))

    def isPublic(address: InetAddress): Boolean = {
      val bytes = address.getAddress.map(_ & 0xff)
      val a = bytes(0)
      val b = bytes(1)
      val c = bytes(2)
      if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
          address.isSiteLocalAddress || address.isMulticastAddress) false
      else address match {
        case _: Inet4Address =>
          // Exclude shared, special-purpose, documentation and reserved networks.
          a != 0 && a < 224 && !(a == 100 && b >= 64 && b <= 127) &&
          !(a == 192 && b == 0 && (c == 0 || c == 2)) &&
          !(a == 192 && b == 88 && c == 99) &&
          !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
          !(a == 203 && b == 0 && c == 113)
        case ipv6: Inet6Address =>
          // Require global unicast; exclude special-purpose and transition ranges.
          ipv6.getScopeId == 0 && (a & 0xe0) == 0x20 && !(a == 0x20 && b == 0x02) &&
          !(a == 0x20 && b == 0x01 && (bytes(2) < 2 ||
            (bytes(2) == 0x0d && bytes(3) == 0xb8))) &&
          !(a == 0x3f && b == 0xff)
        case _ => false
      }
    }

    Try(Uri(url)).toOption match {
      case Some(uri) if Set("http", "https").contains(uri.scheme) &&
          uri.authority.host.address.nonEmpty && uri.authority.userinfo.isEmpty &&
          uri.authority.port <= 65535 =>
        val host = uri.authority.host.address
        val addresses = Future {
          blocking(InetAddress.getAllByName(host).toVector)
        }.recover { case _: UnknownHostException => Vector.empty[InetAddress] }
        addresses.flatMap { resolved =>
          resolved.headOption.filter(_ => resolved.forall(isPublic)) match {
            case Some(address) =>
              // Pin TCP to the checked address while retaining the URI host for HTTP and TLS.
              val transport = new ClientTransport {
                override def connectTo(
                    hostname: String,
                    port: Int,
                    settings: ClientConnectionSettings
                )(implicit actorSystem: ActorSystem): Flow[ByteString, ByteString, Future[Http.OutgoingConnection]] =
                  ClientTransport.TCP.connectTo(address.getHostAddress, port, settings)(actorSystem)
              }
              val settings = ConnectionPoolSettings(system).withTransport(transport)
              // singleRequest returns redirect responses without following them.
              Http().singleRequest(HttpRequest(uri = uri), settings = settings)
            case None => rejected
          }
        }
      case _ => rejected
    }
  }
}
