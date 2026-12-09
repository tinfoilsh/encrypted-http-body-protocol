package sh.tinfoil.ehbp.client

import com.sun.net.httpserver.HttpServer
import okhttp3.Cache
import okhttp3.OkHttpClient
import okhttp3.Headers
import okhttp3.MediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.BufferedSink
import okio.BufferedSource
import okio.ForwardingSink
import okio.blackholeSink
import okio.buffer
import okio.source
import sh.tinfoil.ehbp.EhbpTestServer
import sh.tinfoil.ehbp.toHex
import sh.tinfoil.ehbp.identity.KemIdMlkem768X25519
import sh.tinfoil.ehbp.identity.KeyConfigError
import sh.tinfoil.ehbp.identity.isKeyConfigError
import sh.tinfoil.ehbp.identity.newIdentity
import sh.tinfoil.ehbp.protocol.Code
import sh.tinfoil.ehbp.protocol.EncapsulatedKeyHeader
import sh.tinfoil.ehbp.protocol.ProtocolError
import sh.tinfoil.ehbp.protocol.ResponseNonceHeader
import sh.tinfoil.ehbp.protocol.codeOf
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ClientTest {
    private fun echoServer() = EhbpTestServer(newIdentity()) { _, body -> 200 to body }
    private fun post(url: String, body: String) = Request.Builder().url(url).post(body.toByteArray().toRequestBody()).build()
    private fun port(srv: EhbpTestServer) = srv.url.substringAfterLast(':')

    @Test
    fun hybridKemRoundTrip() = EhbpTestServer(newIdentity(KemIdMlkem768X25519)) { ex, body ->
        assertEquals(2 * 1120, ex.requestHeaders.getFirst(EncapsulatedKeyHeader).length); 200 to body
    }.use { srv ->
        val resp = newTransport(srv.url).roundTrip(post("${srv.url}/echo", "hello"))
        assertEquals("hello", resp.body!!.string())
    }

    @Test
    fun secureRoundTripAndTokenLifecycle() = echoServer().use { srv ->
        val tr = newTransport(srv.url)
        assertNull(tr.getSessionRecoveryToken())
        srv.contentLength = true
        val resp = tr.roundTrip(post("${srv.url}/echo", "hello"))
        assertEquals(200, resp.code)
        assertNotNull(resp.header(ResponseNonceHeader))
        assertNull(resp.header("Content-Length"), "the encrypted length must not describe the plaintext stream")
        assertNotNull(tr.getSessionRecoveryToken(), "token available until the body is consumed")
        assertEquals("hello", resp.body!!.string())
        assertNull(tr.getSessionRecoveryToken(), "token consumed at EOF")
    }

    @Test
    fun largeBodyStreamsInBothDirections() = echoServer().use { srv ->
        val body = ByteArray(300_000) { (it * 7).toByte() }
        val resp = newTransport(srv.url).roundTrip(Request.Builder().url("${srv.url}/echo").post(body.toRequestBody()).build())
        assertContentEquals(body, resp.body!!.bytes())
    }

    @Test
    fun bodylessRequestsPassThrough() = EhbpTestServer(newIdentity()) { ex, _ ->
        assertNull(ex.requestHeaders.getFirst(EncapsulatedKeyHeader)); 200 to "plain".toByteArray()
    }.use { srv ->
        val tr = newTransport(srv.url)
        val resp = tr.roundTrip(Request.Builder().url("${srv.url}/x").build())
        assertNull(resp.header(ResponseNonceHeader))
        assertEquals("plain", resp.body!!.string())
        assertNull(tr.getSessionRecoveryToken())
    }

    @Test
    fun rejectsNonceLessSuccessResponse() = echoServer().use { srv ->
        srv.suppressNonce = true
        srv.tweak = { _, _ -> "substituted".toByteArray() }
        val tr = newTransport(srv.url)
        val e = assertFailsWith<ProtocolError> { tr.roundTrip(post("${srv.url}/x", "hi")) }
        assertEquals(Code.MissingResponseNonce, e.code)
        assertNull(tr.getSessionRecoveryToken())
    }

    @Test
    fun passesThroughNonceLessErrorResponse() = EhbpTestServer(newIdentity()) { _, _ -> 503 to "busy".toByteArray() }.use { srv ->
        srv.suppressNonce = true
        srv.tweak = { _, _ -> "busy".toByteArray() }
        val tr = newTransport(srv.url)
        val resp = tr.roundTrip(post("${srv.url}/x", "hi"))
        assertEquals(503, resp.code)
        assertEquals("busy", resp.body!!.string())
        assertNull(tr.getSessionRecoveryToken(), "pass-through consumes the token")
    }

    @Test
    fun redirectsAreReturnedNotFollowed() = EhbpTestServer(newIdentity()) { ex, _ ->
        if (ex.requestURI.path == "/elsewhere") 200 to "followed".toByteArray()
        else { ex.responseHeaders.set("Location", "/elsewhere"); 302 to ByteArray(0) }
    }.use { srv ->
        // A bodyless GET and a 302 is exactly what OkHttp would follow on its own.
        val following = OkHttpClient.Builder().followRedirects(true).build()
        val resp = newTransport(srv.url, following).roundTrip(Request.Builder().url("${srv.url}/x").build())
        assertEquals(302, resp.code, "a single transaction: the 3xx surfaces to the caller")
    }

    @Test
    fun hostHeaderFollowsTheUrlAndCallersCannotSetIt() {
        val seen = ArrayList<String>()
        EhbpTestServer(newIdentity()) { ex, body -> seen += ex.requestHeaders.getFirst("Host"); 200 to body }.use { srv ->
            val tr = newTransport(srv.url)
            // SPEC 5.1: Host is reserved; a caller-supplied value is rejected before anything is sent.
            for (req in listOf(Request.Builder().url("${srv.url}/x").header("Host", "attacker.invalid").build(),
                Request.Builder().url("${srv.url}/x").header("host", "attacker.invalid").post("b".toByteArray().toRequestBody()).build())) {
                assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { tr.roundTrip(req) }.code)
            }
            tr.roundTrip(Request.Builder().url("${srv.url}/x").build()).body!!.bytes()
            tr.roundTrip(post("${srv.url}/x", "b")).body!!.bytes()
            val expected = srv.url.removePrefix("http://")
            assertEquals(listOf(expected, expected), seen)
        }
    }

    @Test
    fun unknownLengthProducerRunsOnceAndItsFirstFlushReachesTheWire() {
        val flushed = CountDownLatch(1)
        val writes = AtomicInteger()
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            val wire = object : ForwardingSink(blackholeSink()) {
                override fun flush() { flushed.countDown() }
            }
            wire.buffer().use { chain.request().body!!.writeTo(it) }
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(503).message("busy").body("busy".toResponseBody()).build()
        }.build()
        val tr = newTransportWithIdentity(newIdentity(), http)
        val producer = object : RequestBody() {
            override fun contentType() = null
            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeByte(1).flush()
                check(flushed.await(5, TimeUnit.SECONDS)) { "first flush was buffered until EOF" }
                sink.writeByte(2)
            }
        }
        val req = Request.Builder().url("https://example.test/").post(producer).build()
        tr.roundTrip(req).use { assertEquals(503, it.code) }
        assertEquals(1, writes.get())
    }

    @Test
    fun failingUnknownLengthProducerNeverCompletesAsAnEmptyOrPartialUpload() {
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            blackholeSink().buffer().use { chain.request().body!!.writeTo(it) }
            error("a failed upload completed")
        }.build()
        val tr = newTransportWithIdentity(newIdentity(), http)
        for (hasPrefix in listOf(false, true)) {
            val producer = object : RequestBody() {
                override fun contentType() = null
                override fun writeTo(sink: BufferedSink) {
                    if (hasPrefix) sink.writeByte(1).flush()
                    throw IOException("producer failed")
                }
            }
            val req = Request.Builder().url("https://example.test/").post(producer).build()
            assertEquals("producer failed", assertFailsWith<IOException> { tr.roundTrip(req) }.message)
            assertNull(tr.getSessionRecoveryToken())
        }
    }

    @Test
    fun closingTheBodyBeforeEofConsumesTheToken() = echoServer().use { srv ->
        val tr = newTransport(srv.url)
        val resp = tr.roundTrip(post("${srv.url}/echo", "hello"))
        assertEquals('h'.code, resp.body!!.byteStream().read())
        assertNotNull(tr.getSessionRecoveryToken(), "token available while the body is open")
        resp.close()
        assertNull(tr.getSessionRecoveryToken(), "an abandoned body consumes the token (SPEC 6.3)")
    }

    @Test
    fun bodylessRequestsDropCallerFramingHeaders() {
        val seen = AtomicReference<String?>("unset")
        EhbpTestServer(newIdentity()) { ex, _ -> seen.set(ex.requestHeaders.getFirst("Content-Length")); 200 to ByteArray(0) }.use { srv ->
            // Go's transport never writes these from req.Header; OkHttp would send them verbatim on a
            // bodyless request and the server would then wait for a body that never comes.
            val http = OkHttpClient.Builder().readTimeout(2, TimeUnit.SECONDS).build()
            val req = Request.Builder().url("${srv.url}/x").header("Content-Length", "5").header("Transfer-Encoding", "chunked").build()
            assertEquals(200, newTransport(srv.url, http).roundTrip(req).code)
            assertNull(seen.get())
        }
    }

    @Test
    fun passThroughNeedsEveryNonceHeaderAbsent() = EhbpTestServer(newIdentity()) { _, _ -> 503 to ByteArray(0) }.use { srv ->
        // First value present, second empty: Go reads the first and fails DUPLICATE; so must we.
        srv.tweak = { ex, framed -> ex.responseHeaders.add(ResponseNonceHeader, "00".repeat(32)); ex.responseHeaders.add(ResponseNonceHeader, ""); framed }
        assertEquals(Code.DuplicateResponseNonce, assertFailsWith<ProtocolError> { newTransport(srv.url).roundTrip(post("${srv.url}/x", "hi")) }.code)
    }

    @Test
    fun encryptedSuccessWithEmptyPlaintextRequiresAFrame() = EhbpTestServer(newIdentity()) { _, _ -> 200 to ByteArray(0) }.use { srv ->
        srv.contentLength = true
        val tr = newTransport(srv.url)
        val req = post("${srv.url}/x", "hi")
        tr.roundTrip(req).use { assertEquals("", it.body!!.string()) }

        srv.tweak = { _, _ -> ByteArray(0) }
        assertEquals(Code.FramingTruncated, assertFailsWith<ProtocolError> { tr.roundTrip(req) }.code)
        assertNull(tr.getSessionRecoveryToken())
    }

    @Test
    fun forgedSuccessNeverReachesTheCaller() {
        val identity = newIdentity()
        val random = java.security.SecureRandom()
        for (body in listOf(ByteArray(0), ByteArray(8), java.nio.ByteBuffer.allocate(36).putInt(32).put(ByteArray(32).also { random.nextBytes(it) }).array())) {
            var closed = false
            val http = OkHttpClient.Builder().addInterceptor { chain ->
                val src = object : java.io.ByteArrayInputStream(body) {
                    override fun close() { closed = true; super.close() }
                }
                Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                    .code(200).message("OK")
                    .addHeader(ResponseNonceHeader, ByteArray(32).also { random.nextBytes(it) }.toHex())
                    .body(object : ResponseBody() {
                        private val s = src.source().buffer()
                        override fun contentType(): MediaType? = null
                        override fun contentLength() = -1L
                        override fun source(): BufferedSource = s
                    }).build()
            }.build()
            val tr = newTransportWithConfig("https://example.test", identity.marshalConfig(), http)
            val e = assertFailsWith<ProtocolError> { tr.roundTrip(post("https://example.test/x", "request")) }
            assertEquals(if (body.size == 36) Code.AEADDecryptFailed else Code.FramingTruncated, e.code)
            assertNull(tr.getSessionRecoveryToken(), "a forged success consumes the token")
            assertTrue(closed, "the forged body is closed")
        }
    }

    @Test
    fun encryptedRedirectClearsTheTokenWithOrWithoutANonce() = EhbpTestServer(newIdentity()) { _, _ -> 302 to ByteArray(0) }.use { srv ->
        val tr = newTransport(srv.url)
        for (suppress in listOf(true, false)) {
            srv.suppressNonce = suppress
            assertEquals(Code.UnexpectedRedirect, assertFailsWith<ProtocolError> {
                tr.roundTrip(post("${srv.url}/x", "hi"))
            }.code)
            assertNull(tr.getSessionRecoveryToken())
        }
    }

    @Test
    fun tokenClearedWhenTheRequestCannotBeSent() {
        val port = java.net.ServerSocket(0).use { it.localPort } // closed again: nothing listens
        val tr = newTransportWithIdentity(newIdentity())
        assertFailsWith<IOException> { tr.roundTrip(post("http://127.0.0.1:$port/x", "hi")) }
        assertNull(tr.getSessionRecoveryToken(), "token consumed by the transport failure")
    }

    @Test
    fun rejectsDuplicateResponseNonce() = echoServer().use { srv ->
        srv.tweak = { ex, framed -> ex.responseHeaders.add(ResponseNonceHeader, "00".repeat(32)); ex.responseHeaders.add(ResponseNonceHeader, "11".repeat(32)); framed }
        val e = assertFailsWith<ProtocolError> { newTransport(srv.url).roundTrip(post("${srv.url}/x", "hi")) }
        assertEquals(Code.DuplicateResponseNonce, e.code)
    }

    @Test
    fun emptyFirstNonceCannotTurnAnErrorIntoPassThrough() {
        val identity = newIdentity()
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(503).message("Service Unavailable")
                .headers(Headers.Builder()
                    .add(ResponseNonceHeader, "")
                    .add(ResponseNonceHeader, "00".repeat(32)).build())
                .body("forged plaintext".toResponseBody()).build()
        }.build()
        val tr = newTransportWithConfig("https://example.test", identity.marshalConfig(), http)
        assertEquals(Code.DuplicateResponseNonce, assertFailsWith<ProtocolError> {
            tr.roundTrip(post("https://example.test/x", "request"))
        }.code)
    }

    @Test
    fun encrypted422IsNotTreatedAsAKeyConfigMismatch() {
        val identity = newIdentity()
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(422).message("Unprocessable Content")
                .addHeader(ResponseNonceHeader, "00".repeat(32))
                .addHeader("Content-Type", "application/problem+json")
                .body("""{"type":"urn:ietf:params:ehbp:error:key-config","title":"retry"}""".toResponseBody())
                .build()
        }.build()
        val tr = newTransportWithConfig("https://example.test", identity.marshalConfig(), http)
        assertEquals(Code.ChunkTooLarge, assertFailsWith<ProtocolError> {
            tr.roundTrip(post("https://example.test/x", "request"))
        }.code)
    }

    @Test
    fun rejectsInvalidResponseNonce() = echoServer().use { srv ->
        srv.tweak = { ex, framed -> ex.responseHeaders.set(ResponseNonceHeader, "abc"); framed }
        assertEquals(Code.InvalidResponseNonce, assertFailsWith<ProtocolError> { newTransport(srv.url).roundTrip(post("${srv.url}/x", "hi")) }.code)
    }

    @Test
    fun keyConfigMismatchIsSurfacedAndOtherProblemsPassThrough() {
        val problem = """{"type":"urn:ietf:params:ehbp:error:key-config","title":"stale key"}"""
        var body = problem
        EhbpTestServer(newIdentity()) { _, _ -> 422 to ByteArray(0) }.use { srv ->
            srv.suppressNonce = true
            srv.tweak = { ex, _ ->
                ex.responseHeaders.set("Content-Type", "application/problem+json; charset=utf-8")
                body.toByteArray()
            }
            val tr = newTransport(srv.url)
            val e = assertFailsWith<KeyConfigError> { tr.roundTrip(post("${srv.url}/x", "hi")) }
            assertTrue(isKeyConfigError(e))
            assertEquals(Code.KeyConfigMismatch, codeOf(e))
            assertEquals("KEY_CONFIG_MISMATCH: stale key", e.message)
            assertNull(tr.getSessionRecoveryToken())

            body = """{"type":"urn:example:other","title":"nope"}"""
            val resp = tr.roundTrip(post("${srv.url}/x", "hi"))
            assertEquals(422, resp.code)
            assertEquals(body, resp.body!!.string(), "body intact after inspection")

            // Oversized problem documents are not parsed (bounded peek) and pass through intact.
            body = """{"type":"urn:ietf:params:ehbp:error:key-config","title":"${"x".repeat(70_000)}"}"""
            val big = tr.roundTrip(post("${srv.url}/x", "hi"))
            assertEquals(422, big.code)
            assertEquals(body.length, big.body!!.bytes().size)

            // Deeply nested arrays overflow kotlinx's recursive parser; that is "not a problem
            // document", never an escaped StackOverflowError that would leak the exchange.
            body = """{"type":""" + "[".repeat(50_000)
            val deep = tr.roundTrip(post("${srv.url}/x", "hi"))
            assertEquals(422, deep.code)
            assertEquals(body.length, deep.body!!.bytes().size)
            assertNull(tr.getSessionRecoveryToken(), "pass-through consumes the token")

            // SPEC 5.4.2: JSON member names are case-sensitive; "Type" is not the type member.
            body = """{"Type":"urn:ietf:params:ehbp:error:key-config","Title":"rotated"}"""
            tr.roundTrip(post("${srv.url}/x", "hi")).use { resp -> assertEquals(422, resp.code) }

            // A non-string title falls back to the default; the type member alone decides.
            body = """{"type":"urn:ietf:params:ehbp:error:key-config","title":7}"""
            assertEquals("KEY_CONFIG_MISMATCH: key configuration mismatch", assertFailsWith<KeyConfigError> { tr.roundTrip(post("${srv.url}/x", "hi")) }.message)
        }
    }

    @Test
    fun requestGuardsNeverReachTheWire() {
        val hits = AtomicInteger()
        EhbpTestServer(newIdentity()) { _, body -> hits.incrementAndGet(); 200 to body }.use { srv ->
            val tr = newTransportWithConfig(srv.url, srv.identity.marshalConfig())
            for (name in listOf(ResponseNonceHeader, EncapsulatedKeyHeader)) {
                val reserved = Request.Builder().url("${srv.url}/x").header(name, "0".repeat(64)).post("x".toByteArray().toRequestBody()).build()
                assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { tr.roundTrip(reserved) }.code)
            }
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { tr.roundTrip(post("http://attacker.invalid/x", "x")) }.code)
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { tr.roundTrip(post("http://127.0.0.1:${port(srv).toInt() + 1}/x", "x")) }.code)
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { tr.roundTrip(post("http://u:p@127.0.0.1:${port(srv)}/x", "x")) }.code)
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { newTransport("http://u:p@localhost/") }.code)
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { newTransport("ftp://localhost/") }.code)
            assertEquals(Code.InvalidInput, assertFailsWith<ProtocolError> { newTransport("not a url") }.code)
            assertEquals(0, hits.get())
            // Scheme and host compare case-insensitively; the default port matches an explicit one.
            tr.roundTrip(post("HTTP://127.0.0.1:${port(srv)}/x", "x")).body!!.bytes()
            assertEquals(1, hits.get())
        }
    }

    @Test
    fun neverUsesTheCallersHttpCache() {
        val hits = AtomicInteger()
        EhbpTestServer(newIdentity()) { ex, _ ->
            hits.incrementAndGet(); ex.responseHeaders.set("Cache-Control", "public, max-age=3600"); 200 to "cacheable".toByteArray()
        }.use { srv ->
            val dir = File.createTempFile("ehbp-cache", "").also { it.delete(); it.mkdirs() }
            val cache = Cache(dir, 10L shl 20)
            val tr = newTransport(srv.url, OkHttpClient.Builder().cache(cache).build())
            repeat(2) { tr.roundTrip(Request.Builder().url("${srv.url}/keys-like").build()).body!!.bytes() }
            assertEquals(2, hits.get(), "every request reaches the server")
            assertEquals(0, cache.requestCount(), "the derived client has no cache at all")
            assertEquals(0, cache.writeSuccessCount())
            dir.deleteRecursively()
        }
    }

    @Test
    fun transportWithIdentityEnforcesNoOrigin() = echoServer().use { srv ->
        val tr = newTransportWithIdentity(srv.identity)
        // A different host string for the same listener: an origin pin would reject it.
        assertEquals("ok", tr.roundTrip(post("http://localhost:${port(srv)}/x", "ok")).body!!.string())
    }

    @Test
    fun discoveryRejectsBadContentTypeAndStatus() {
        val cfg = newIdentity().marshalConfig()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        var mode = ""
        val seenQuery = AtomicReference<String?>()
        server.createContext("/.well-known/hpke-keys") { ex ->
            seenQuery.set(ex.requestURI.rawQuery)
            ex.responseHeaders.set("Content-Type", if (mode == "ct") "text/plain" else "Application/OHTTP-Keys; charset=utf-8")
            ex.sendResponseHeaders(if (mode == "status") 404 else 200, cfg.size.toLong())
            ex.responseBody.use { it.write(cfg) }
        }
        server.start()
        try {
            val base = "http://127.0.0.1:${server.address.port}"
            mode = "ct"
            assertEquals(Code.InvalidKeyConfig, assertFailsWith<ProtocolError> { newTransport(base) }.code)
            mode = "status"
            assertEquals(Code.InvalidKeyConfig, assertFailsWith<ProtocolError> { newTransport(base) }.code)
            mode = ""
            assertContentEquals(cfg, newTransport("$base/some/path?q=1").serverIdentity().marshalConfig())
            assertNull(seenQuery.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun discoveryDoesNotFollowRedirects() {
        val targetHits = AtomicInteger()
        val target = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        target.createContext("/") { ex ->
            targetHits.incrementAndGet()
            val cfg = newIdentity().marshalConfig()
            ex.responseHeaders.set("Content-Type", "application/ohttp-keys")
            ex.sendResponseHeaders(200, cfg.size.toLong())
            ex.responseBody.use { it.write(cfg) }
        }
        target.start()
        val source = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        source.createContext("/.well-known/hpke-keys") { ex ->
            ex.responseHeaders.set("Location", "http://127.0.0.1:${target.address.port}/keys")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        source.start()
        try {
            assertEquals(Code.InvalidKeyConfig, assertFailsWith<ProtocolError> {
                newTransport("http://127.0.0.1:${source.address.port}")
            }.code)
            assertEquals(0, targetHits.get())
        } finally {
            source.stop(0)
            target.stop(0)
        }
    }

    @Test
    fun discoveryBoundsTrailingData() {
        val cfg = newIdentity().marshalConfig()
        // Endless zeros after the config: an unknown KEM id stops parsing, and
        // the 64 KiB cap stops reading.
        val stream = object : InputStream() {
            private var pos = 0
            override fun read(): Int {
                if (pos >= 64 * 1024 + 8) throw IOException("unbounded trailing data was read")
                return if (pos < cfg.size) cfg[pos++].toInt() and 0xff else { pos++; 0 }
            }
        }
        val http = OkHttpClient.Builder().addInterceptor { chain ->
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1)
                .code(200).message("OK")
                .addHeader("Content-Type", "application/ohttp-keys")
                .body(object : ResponseBody() {
                    private val src = stream.source().buffer()
                    override fun contentType(): MediaType? = null
                    override fun contentLength() = -1L
                    override fun source(): BufferedSource = src
                }).build()
        }.build()
        val tr = newTransport("https://example.test", http)
        assertContentEquals(cfg, tr.serverIdentity().marshalConfig())
    }

    @Test
    fun publishesRecoveryTokenBeforeSendingAndClearsItOnStreamFailure() {
        val release = CountDownLatch(1)
        val started = CountDownLatch(1)
        EhbpTestServer(newIdentity()) { _, body -> started.countDown(); release.await(5, TimeUnit.SECONDS); 200 to body }.use { srv ->
            srv.tweak = { _, framed -> framed.also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() } }
            val tr = newTransport(srv.url)
            var err: Throwable? = null
            val t = thread {
                // Two frames: the first authenticates, so the tampered second fails in the body stream.
                err = runCatching {
                    val resp = tr.roundTrip(post("${srv.url}/x", "payload".repeat(2000)))
                    assertNotNull(tr.getSessionRecoveryToken(), "token held while the body streams")
                    resp.body!!.bytes()
                }.exceptionOrNull()
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertNotNull(tr.getSessionRecoveryToken(), "token readable while the response is pending")
            release.countDown()
            t.join()
            assertEquals(Code.AEADDecryptFailed, codeOf(assertNotNull(err as? IOException)))
            assertNull(tr.getSessionRecoveryToken(), "token cleared after the stream failed")
        }
    }

    @Test
    fun latestRequestOwnsRecoveryToken() = echoServer().use { srv ->
        val tr = newTransport(srv.url)
        val first = tr.roundTrip(post("${srv.url}/x", "one"))
        val firstToken = tr.getSessionRecoveryToken()
        val second = tr.roundTrip(post("${srv.url}/x", "two"))
        val secondToken = tr.getSessionRecoveryToken()
        assertNotNull(secondToken)
        assertTrue(!firstToken!!.requestEnc.contentEquals(secondToken.requestEnc))
        first.body!!.bytes() // completing the older exchange must not clear the newer token
        assertTrue(tr.getSessionRecoveryToken() === secondToken)
        second.body!!.bytes()
        assertNull(tr.getSessionRecoveryToken())
    }
}
