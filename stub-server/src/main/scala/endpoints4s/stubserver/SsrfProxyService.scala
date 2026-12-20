package endpoints4s.stubserver

import java.net.{InetAddress, UnknownHostException}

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
    implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher

    def refused: Future[HttpResponse] =
      Future.successful(HttpResponse(StatusCodes.BadRequest, entity = "A public HTTP(S) URL is required"))

    Try(Uri(url)).toOption match {
      case Some(target)
          if (target.scheme == "http" || target.scheme == "https") &&
            !target.authority.host.isEmpty && target.authority.userinfo.isEmpty =>
        Future {
          blocking {
            try InetAddress.getAllByName(target.authority.host.address()).toList
            catch { case _: UnknownHostException => Nil }
          }
        }.flatMap {
          case addresses @ (address :: _) if addresses.forall(isPublicAddress) =>
            // Pin TCP to the checked IP while retaining the URI hostname for Host and TLS.
            val settings = ConnectionPoolSettings(system).withTransport(PinnedTransport(address))
            // singleRequest returns redirect responses without following them.
            Http().singleRequest(HttpRequest(uri = target), settings = settings)
          case _ => refused
        }
      case _ => refused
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
    val bytes = address.getAddress.map(_ & 0xff)
    if (bytes.length == 4) {
      val a = bytes(0)
      val b = bytes(1)
      val c = bytes(2)
      a > 0 && a < 224 && a != 10 && a != 127 &&
      !(a == 100 && b >= 64 && b <= 127) &&
      !(a == 169 && b == 254) &&
      !(a == 172 && b >= 16 && b <= 31) &&
      !(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
      !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
      !(a == 203 && b == 0 && c == 113)
    } else {
      // Only global unicast; exclude IETF special assignments, documentation and 6to4.
      bytes.length == 16 && (bytes(0) & 0xe0) == 0x20 &&
      !(bytes(0) == 0x20 && bytes(1) == 0x01 &&
        (bytes(2) < 2 || (bytes(2) == 0x0d && bytes(3) == 0xb8))) &&
      !(bytes(0) == 0x20 && bytes(1) == 0x02) &&
      !(bytes(0) == 0x3f && bytes(1) == 0xff)
    }
  }
}
