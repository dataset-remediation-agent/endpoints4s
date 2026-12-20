package endpoints4s.stubserver

import java.net.InetAddress

import org.apache.pekko.actor.ActorSystem
import org.apache.pekko.http.scaladsl.ClientTransport
import org.apache.pekko.http.scaladsl.Http
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, StatusCodes, Uri}
import org.apache.pekko.http.scaladsl.settings.{ClientConnectionSettings, ConnectionPoolSettings}

import scala.concurrent.{Future, blocking}
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  private def isPublicAddress(address: InetAddress): Boolean = {
    val bytes = address.getAddress.map(_ & 0xff)
    if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
        address.isSiteLocalAddress || address.isMulticastAddress) false
    else if (bytes.length == 4) {
      val a = bytes(0)
      val b = bytes(1)
      val c = bytes(2)
      a != 0 && a < 224 &&
      !(a == 100 && b >= 64 && b <= 127) &&
      !(a == 192 && b == 0 && (c == 0 || c == 2)) &&
      !(a == 192 && b == 88 && c == 99) &&
      !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
      !(a == 203 && b == 0 && c == 113)
    } else {
      // Accept global unicast, excluding special-purpose and transition ranges.
      (bytes(0) & 0xe0) == 0x20 &&
      !(bytes(0) == 0x20 && bytes(1) == 0x01 &&
        (bytes(2) < 2 || (bytes(2) == 0x0d && bytes(3) == 0xb8))) &&
      !(bytes(0) == 0x20 && bytes(1) == 0x02) &&
      !(bytes(0) == 0x3f && bytes(1) == 0xff)
    }
  }
  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher
    val destination = Future {
      blocking {
        for {
          uri <- Try(Uri(url)).toOption
          if (uri.scheme == "http" || uri.scheme == "https") && uri.authority.host.address.nonEmpty && uri.authority.userinfo.isEmpty
          addresses <- Try(InetAddress.getAllByName(uri.authority.host.address)).toOption
          if addresses.forall(isPublicAddress)
          address <- addresses.headOption
        } yield (uri, address)
      }
    }

    destination.flatMap {
      case Some((uri, address)) =>
        // Pin the TCP destination without changing the HTTP authority or TLS hostname.
        val transport = new ClientTransport {
          override def connectTo(host: String, port: Int, settings: ClientConnectionSettings)(
              implicit actorSystem: ActorSystem
          ): org.apache.pekko.stream.scaladsl.Flow[
            org.apache.pekko.util.ByteString,
            org.apache.pekko.util.ByteString,
            Future[Http.OutgoingConnection]
          ] = ClientTransport.TCP.connectTo(address.getHostAddress, port, settings)(actorSystem)
        }
        val pool = ConnectionPoolSettings(system)
        val settings = pool.withConnectionSettings(pool.connectionSettings.withTransport(transport))
        // singleRequest returns redirects as responses; it does not follow them.
        Http().singleRequest(HttpRequest(uri = uri), settings = settings)
      case None =>
        Future.successful(HttpResponse(StatusCodes.BadRequest, entity = "Invalid or disallowed URL"))
    }
  }
}

