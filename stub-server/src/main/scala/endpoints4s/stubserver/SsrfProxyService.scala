package endpoints4s.stubserver

import java.net.{InetAddress, InetSocketAddress, UnknownHostException}

import org.apache.pekko.actor.ActorSystem
import org.apache.pekko.http.scaladsl.{ClientTransport, Http}
import org.apache.pekko.http.scaladsl.model.{HttpRequest, HttpResponse, StatusCodes, Uri}
import org.apache.pekko.http.scaladsl.settings.{ClientConnectionSettings, ConnectionPoolSettings}
import org.apache.pekko.stream.scaladsl.{Flow, Tcp}
import org.apache.pekko.util.ByteString

import scala.concurrent.Future
import scala.util.Try

/** Service that fetches a URL and returns the response.
  * Used for proxying requests to external URLs.
  */
object SsrfProxyService {

  def fetchUrl(url: String)(implicit
      system: org.apache.pekko.actor.ActorSystem
  ): Future[HttpResponse] = {
    def invalidTarget: Future[HttpResponse] =
      Future.successful(HttpResponse(StatusCodes.BadRequest, entity = "Invalid fetch URL"))

    Try(Uri(url)).toOption match {
      case Some(uri)
          if Set("http", "https").contains(uri.scheme) &&
            !uri.authority.host.isEmpty && uri.authority.userinfo.isEmpty &&
            uri.authority.port <= 65535 =>
        implicit val executionContext: scala.concurrent.ExecutionContext = system.dispatcher
        val dnsDispatcher = system.dispatchers.lookup("pekko.actor.default-blocking-io-dispatcher")
        val resolved = Future {
          try {
            val addresses = InetAddress.getAllByName(uri.authority.host.address)
            if (addresses.nonEmpty && addresses.forall(isPublicAddress)) addresses.headOption else None
          } catch {
            case _: UnknownHostException => None
          }
        }(dnsDispatcher)
        resolved.flatMap {
          case Some(address) =>
            // Pin the TCP destination without changing the HTTP Host or HTTPS TLS identity.
            val transport = new ClientTransport {
              override def connectTo(host: String, port: Int, settings: ClientConnectionSettings)(
                  implicit actorSystem: ActorSystem
              ): Flow[ByteString, ByteString, Future[Http.OutgoingConnection]] =
                Tcp()(actorSystem).outgoingConnection(
                  new InetSocketAddress(address, port),
                  options = settings.socketOptions,
                  connectTimeout = settings.connectingTimeout,
                  idleTimeout = settings.idleTimeout
                )
            }
            // singleRequest does not follow redirects.
            Http().singleRequest(
              HttpRequest(uri = uri),
              settings = ConnectionPoolSettings(system).withTransport(transport)
            )
          case None => invalidTarget
        }
      case _ => invalidTarget
    }
  }

  private def isPublicAddress(address: InetAddress): Boolean = {
    val bytes = address.getAddress.map(_ & 0xff)
    // The JDK normally returns Inet4Address for mapped IPv6, but also handle the raw form.
    val ip =
      if (bytes.length == 16 && bytes.take(10).forall(_ == 0) &&
          bytes(10) == 255 && bytes(11) == 255) bytes.drop(12)
      else bytes

    if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
        address.isSiteLocalAddress || address.isMulticastAddress) false
    else if (ip.length == 4) {
      val a = ip(0)
      val b = ip(1)
      val c = ip(2)
      !(a == 0 || a == 10 || a == 127 || a >= 224 ||
        (a == 100 && b >= 64 && b <= 127) ||
        (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) ||
        (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
        (a == 203 && b == 0 && c == 113))
    } else {
      // Global unicast only; exclude special-purpose, transition and documentation prefixes.
      (ip(0) & 0xe0) == 0x20 &&
      !(ip(0) == 0x20 && (ip(1) == 2 ||
        (ip(1) == 1 && (ip(2) < 2 || (ip(2) == 0x0d && ip(3) == 0xb8))))) &&
      !(ip(0) == 0x3f && ip(1) == 0xff && ip(2) < 16)
    }
  }

