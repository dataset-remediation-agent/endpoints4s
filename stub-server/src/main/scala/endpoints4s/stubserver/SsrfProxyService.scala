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

  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    val rejected = HttpResponse(StatusCodes.BadRequest, entity = "A public HTTP(S) URL is required")
    implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher

    Try(Uri(url)).toOption.filter { target =>
      (target.scheme == "http" || target.scheme == "https") &&
      target.authority.host.address.nonEmpty && target.authority.userinfo.isEmpty
    } match {
      case None => Future.successful(rejected)
      case Some(target) =>
        val host = target.authority.host.address
        Future {
          blocking {
            Try(InetAddress.getAllByName(host)).toOption.flatMap { addresses =>
              if (addresses.nonEmpty && addresses.forall(isPublicAddress)) addresses.headOption else None
            }
          }
        }(system.dispatchers.lookup("pekko.actor.default-blocking-io-dispatcher")).flatMap {
          case None => Future.successful(rejected)
          case Some(address) =>
            // Pin TCP to the checked IP while retaining the URI hostname for Host and TLS.
            val settings = ConnectionPoolSettings(system).withTransport(PinnedTransport(address))
            // singleRequest returns redirect responses without following them.
            Http().singleRequest(HttpRequest(uri = target), settings = settings)
        }
    }
  }

  private final case class PinnedTransport(address: InetAddress) extends ClientTransport {
    override def connectTo(host: String, port: Int, settings: ClientConnectionSettings)(implicit
        system: ActorSystem
    ): org.apache.pekko.stream.scaladsl.Flow[
      org.apache.pekko.util.ByteString,
      org.apache.pekko.util.ByteString,
      Future[Http.OutgoingConnection]
    ] = ClientTransport.TCP.connectTo(address.getHostAddress, port, settings)
  }

  private def isPublicAddress(address: InetAddress): Boolean = {
    // The JVM normalizes IPv4-mapped IPv6 addresses to four-byte IPv4 addresses.
    val octets = address.getAddress.map(_ & 0xff)
    if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
        address.isSiteLocalAddress || address.isMulticastAddress) false
    else if (octets.length == 4) {
      val a = octets(0)
      val b = octets(1)
      val c = octets(2)
      a > 0 && a < 224 && a != 10 && a != 127 &&
      !(a == 100 && b >= 64 && b <= 127) &&
      !(a == 169 && b == 254) &&
      !(a == 172 && b >= 16 && b <= 31) &&
      !(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
      !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
      !(a == 203 && b == 0 && c == 113)
    } else {
      // Only global unicast IPv6; exclude IETF special assignments, documentation and 6to4.
      octets.length == 16 && (octets(0) & 0xe0) == 0x20 &&
      !(octets(0) == 0x20 && octets(1) == 0x01 &&
        (octets(2) < 2 || (octets(2) == 0x0d && octets(3) == 0xb8))) &&
      !(octets(0) == 0x20 && octets(1) == 0x02) &&
      !(octets(0) == 0x3f && (octets(1) & 0xf0) == 0xf0)
    }
  }

