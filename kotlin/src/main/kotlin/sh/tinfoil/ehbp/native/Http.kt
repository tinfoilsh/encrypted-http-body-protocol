package sh.tinfoil.ehbp.native

import EHBPEvents.BodyEnd
import EHBPEvents.State
import EHBPEvents.Stream
import dafny.Tuple3
import dafny.Tuple4
import okhttp3.Headers
import okhttp3.MediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okio.Buffer
import okio.BufferedSink
import okio.Pipe
import okio.Source
import okio.buffer
import java.io.IOException
import java.math.BigInteger
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

// http: the only block holding native state. One Http per request or
// discovery; the bindings are its methods.

/**
 * Http binds a core state to the native pieces: one OkHttp transaction on
 * [client] (built to never follow redirects) and the caller's request body, or
 * null. The outcome fields are written by the terminal actions and read by the shim.
 */
internal class Http(
    state: State = State.Default(),
    internal val session: Session = Session(),
    private val client: OkHttpClient = OkHttpClient(),
    private val body: RequestBody? = null,
) : EHBPEvents.Http {
    var state = state
        internal set
    private val upload = Pipe(256L * 1024) // the encrypted upload, fed by write
    private val producer = Pipe(64L * 1024) // the caller's body, pushed by its writeTo on its own thread
    private val worker by lazy {
        if (client.callTimeoutMillis > 0) producer.source.timeout().deadline(client.callTimeoutMillis.toLong(), TimeUnit.MILLISECONDS)
        thread(name = "EHBP request body", isDaemon = true) {
            val sink = producer.sink.buffer()
            try { body!!.writeTo(sink); sink.flush() } catch (e: Throwable) { bodyErr = e } finally { producer.sink.runCatching { close() } }
        }
    }
    internal var handed = false // the upload lane owns body
    internal var sendErr: Throwable? = null
    internal var respErr: Throwable? = null
    @Volatile internal var bodyErr: Throwable? = null // native causes behind a Transport failure
    @Volatile private var abortErr: Throwable? = null
    private val bodyRequired = setOf("POST", "PUT", "PATCH", "PROPPATCH", "REPORT") // what OkHttp's HttpMethod.requiresRequestBody says

    // The outcome.
    var response: Response? = null // the native response, every field the stack set
    var failure: Throwable? = null
    var passthrough = false
    var done = false
    var finished = false
    var prefix = ByteArray(0)
    var publicKey = ByteArray(0)
    var plain = ByteArray(0) // EmitPlaintext since the last Read
    var headers: Headers? = null

    // http: the four performers over OkHttp (send, write, read, close), written by hand.
    /** send performs the transaction and reports its head; with a body it blocks while the upload lane feeds the pipe. */
    fun send(verb: String, url: String, headers: List<Pair<String, String>>, hasBody: Boolean): Triple<Boolean, Int, Headers?> {
        // OkHttp insists on a body object for POST and friends; an empty one is bodyless on the wire.
        val native = if (hasBody) streaming() else if (verb in bodyRequired) ByteArray(0).toRequestBody() else null
        val resp = try {
            client.newCall(Request.Builder().url(url).headers(headersOf(headers)).method(verb, native).build()).execute()
        } catch (e: Throwable) {
            sendErr = e
            upload.source.close() // the transport gave up; unblock the upload lane
            return Triple(false, 0, null)
        }
        response = resp
        return Triple(true, resp.code, resp.headers)
    }

    /** streaming is the unknown-length, one-shot upload: every chunk the lane writes is flushed to the wire. */
    private fun streaming() = object : RequestBody() {
        override fun contentType(): MediaType? = null
        override fun contentLength() = -1L
        override fun isOneShot() = true
        override fun writeTo(sink: BufferedSink) {
            val buf = Buffer()
            while (upload.source.read(buf, 64L * 1024) >= 0) {
                sink.write(buf, buf.size)
                sink.flush()
            }
            abortErr?.let { throw it }
        }
    }

    /** write feeds one encrypted chunk; Last ends the upload, Aborted fails it with the code; false once the transport is gone. */
    fun write(data: ByteArray, end: BodyEnd): Boolean {
        try {
            if (data.isNotEmpty()) upload.sink.write(Buffer().write(data), data.size.toLong())
        } catch (e: IOException) {
            close(Stream.create_RequestBody())
            return false
        }
        if (end.is_More) return true
        if (end.is_Aborted) abortErr = error(end.dtor_code(), "request body failed", bodyErr)
        upload.sink.close()
        close(Stream.create_RequestBody())
        return true
    }

    /** read reads once from the caller's body or the native response: chunk, eof, ok. */
    fun read(stream: Stream): Triple<ByteArray, Boolean, Boolean> {
        if (stream.is_RequestBody) worker
        val source = if (stream.is_RequestBody) producer.source else response!!.body!!.source()
        val (chunk, eof) = try { readChunk(source) } catch (e: IOException) {
            if (stream.is_RequestBody) bodyErr = e else respErr = e
            return Triple(ByteArray(0), false, false)
        }
        return Triple(chunk, eof, !(stream.is_RequestBody && eof && bodyErr != null))
    }

    /** close releases the native stream. */
    fun close(stream: Stream) {
        if (stream.is_RequestBody) producer.source.close() else response?.body?.close()
    }

    private fun readChunk(source: Source): Pair<ByteArray, Boolean> {
        val buf = Buffer()
        val n = source.read(buf, 64L * 1024)
        return buf.readByteArray() to (n < 0)
    }

    // The core's Http: each method converts at the runtime boundary and calls one binding.
    override fun Send(verb: Str, url: Str, headers: HeaderSeq, hasBody: Boolean): Tuple4<Boolean, BigInteger, HeaderSeq, Boolean> =
        send(string(verb), string(url), headerPairs(headers), hasBody).let { (ok, status, head) -> Tuple4.create(ok, BigInteger.valueOf(status.toLong()), headerSeq(head ?: emptyList()), false) }
    override fun Write(data: Bytes, end: BodyEnd): Boolean = write(bytes(data), end)
    override fun Read(stream: Stream): Tuple3<Boolean, Bytes, Boolean> = read(stream).let { (data, eof, ok) -> Tuple3.create(ok, seq(data), eof) }
    override fun Close(stream: Stream) = close(stream)
    override fun EmitPlaintext(data: Bytes) { plain += bytes(data) }
}
