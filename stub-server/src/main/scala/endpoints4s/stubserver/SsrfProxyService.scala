package endpoints4s.stubserver

import java.net.{InetAddress, UnknownHostException}

import org.apache.pekko.actor.ActorSystem
import org.apache.pekko.http.scaladsl.{ClientTransport, Http}
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, IllegalUriException, StatusCodes, Uri}
import org.apache.pekko.http.scaladsl.settings.{ClientConnectionSettings, ConnectionPoolSettings}
import org.apache.pekko.stream.scaladsl.Flow
import org.apache.pekko.util.ByteString

import scala.concurrent.{Future, blocking}

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    //CWE-918
    //SINK
    def rejected: Future[HttpResponse] =
      Future.successful(HttpResponse(StatusCodes.BadRequest, entity = "URL must target a public HTTP(S) server"))

    def isPublic(address: InetAddress): Boolean = {
      val bytes = address.getAddress.map(_ & 0xff)
      if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
          address.isSiteLocalAddress || address.isMulticastAddress) false
      else if (bytes.length == 4) {
        val a = bytes(0)
        val b = bytes(1)
        val c = bytes(2)
        !(a == 0 || a >= 224 || (a == 100 && b >= 64 && b <= 127) ||
          (a == 192 && b == 0 && (c == 0 || c == 2)) ||
          (a == 192 && b == 88 && c == 99) ||
          (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
          (a == 203 && b == 0 && c == 113))
      } else {
        // Global unicast only, excluding special-purpose, transition and documentation ranges.
        bytes.length == 16 && (bytes(0) & 0xe0) == 0x20 &&
        !(bytes(0) == 0x20 && (bytes(1) == 2 ||
          (bytes(1) == 1 && (bytes(2) < 2 || (bytes(2) == 0x0d && bytes(3) == 0xb8))))) &&
        !(bytes(0) == 0x3f && bytes(1) == 0xff && bytes(2) < 0x10)
      }
    }

    val parsed = try Some(Uri(url)) catch { case _: IllegalUriException => None }
    parsed match {
      case Some(uri)
          if (uri.scheme == "http" || uri.scheme == "https") &&
            !uri.authority.host.isEmpty && uri.authority.userinfo.isEmpty =>
        implicit val ec: scala.concurrent.ExecutionContext = system.dispatcher
        Future {
          blocking {
            try InetAddress.getAllByName(uri.authority.host.address).toVector
            catch { case _: UnknownHostException => Vector.empty[InetAddress] }
          }
        }.flatMap { addresses =>
          addresses.headOption.filter(_ => addresses.forall(isPublic)) match {
            case None => rejected
            case Some(address) =>
              // Pin the TCP destination while retaining the URI hostname for Host and TLS.
              val transport = new ClientTransport {
                override def connectTo(host: String, port: Int, settings: ClientConnectionSettings)(
                    implicit system: ActorSystem
                ): Flow[ByteString, ByteString, Future[Http.OutgoingConnection]] =
                  ClientTransport.TCP.connectTo(address.getHostAddress, port, settings)
              }
              // Pekko's singleRequest returns redirect responses without following them.
              Http().singleRequest(
                HttpRequest(uri = uri),
                settings = ConnectionPoolSettings(system).withTransport(transport)
              )
          }
        }
      case _ => rejected
    }
  }
}
