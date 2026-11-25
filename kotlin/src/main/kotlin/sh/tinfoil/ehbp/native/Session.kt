package sh.tinfoil.ehbp.native

import EHBP.Token
import EHBPEvents.SessionAction
import EHBPEvents.SessionStore

// session: a mutex around one SessionStore value; every rule is SessionApply (SPEC 6).

internal class Session : EHBPEvents.Session {
    private var store: SessionStore = EHBPEvents.__default.NewSession()

    @Synchronized
    private fun apply(a: SessionAction): SessionStore {
        store = EHBPEvents.__default.SessionApply(store, a)
        return store
    }

    fun beginSession(): Long = apply(SessionAction.create_Begin()).dtor_generation()

    fun publishToken(generation: Long, exportedSecret: ByteArray, requestEnc: ByteArray) {
        apply(SessionAction.create_Publish(generation, Token.create(seq(exportedSecret), seq(requestEnc))))
    }

    fun clearToken(generation: Long) {
        apply(SessionAction.create_Clear(generation))
    }

    /** token returns the stored token, or null. */
    @Synchronized
    fun token(): Token? = store.dtor_token().takeIf { it.is_Some }?.dtor_value()

    // The core's Session: each method converts at the runtime boundary and calls one binding.
    override fun BeginSession(): Long = beginSession()
    override fun PublishToken(generation: Long, exportedSecret: Bytes, requestEnc: Bytes) = publishToken(generation, bytes(exportedSecret), bytes(requestEnc))
    override fun ClearToken(generation: Long) = clearToken(generation)
}
