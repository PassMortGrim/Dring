package fr.dring.test

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Typeface
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.util.Base64
import org.json.JSONObject
import uniffi.dring_android.DringEngine

private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

private fun String.unhex(): ByteArray =
    chunked(2).map { it.toInt(16).toByte() }.toByteArray()

private fun raccourci(hex: String): String =
    if (hex.length > 16) hex.substring(0, 16) + "…" else hex

/**
 * APK de test du moteur E2EE (X3DH + Double Ratchet) sans transport :
 * le bundle s'échange en copiant le JSON, les enveloppes chiffrées en
 * copiant l'hex (SMS, e-mail, n'importe quel canal). Le transport P2P
 * (LAN/libp2p) branchera ces mêmes appels moteur.
 */
class MainActivity : Activity() {

    private lateinit var logView: TextView
    private lateinit var identiteView: TextView
    private lateinit var bundleView: EditText
    private var engine: DringEngine? = null
    private var dest: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        System.loadLibrary("dring_android")
        buildUi()
        chargerMoteur()
    }

    private fun log(message: String) {
        logView.append(message + "\n\n")
    }

    private fun maintenant(): ULong = (System.currentTimeMillis() / 1000).toULong()

    private fun prefs() = getSharedPreferences("dring-test", Context.MODE_PRIVATE)

    private fun champ(hint: String, mono: Boolean = false): EditText {
        val e = EditText(this)
        e.hint = hint
        e.textSize = 14f
        if (mono) e.typeface = Typeface.MONOSPACE
        e.setSingleLine(!mono)
        return e
    }

    private fun bouton(label: String, action: () -> Unit): Button {
        val b = Button(this)
        b.text = label
        b.setOnClickListener {
            try {
                action()
            } catch (err: Throwable) {
                log("Erreur : " + (err.message ?: err.javaClass.simpleName))
            }
        }
        return b
    }

    private fun copier(label: String, texte: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, texte))
        Toast.makeText(this, "Copié : " + label, Toast.LENGTH_SHORT).show()
    }

    private fun rafraichirMoteur() {
        val e = engine ?: return
        identiteView.text = "Identité : " + raccourci(e.identity())
        bundleView.setText(e.bundleJson())
    }

    private fun chargerMoteur() {
        val p = prefs()
        val id = p.getString("identity", null)
        val dh = p.getString("dh", null)
        if (id != null && dh != null) {
            engine = DringEngine.fromSecrets(Base64.getDecoder().decode(id), Base64.getDecoder().decode(dh))
            log("Moteur rechargé, identité : " + raccourci(engine!!.identity()))
        } else {
            val e = DringEngine.new()
            engine = e
            p.edit()
                .putString("identity", Base64.getEncoder().encodeToString(e.identitySecret()))
                .putString("dh", Base64.getEncoder().encodeToString(e.dhSecret()))
                .apply()
            log("Premier lancement, identité : " + raccourci(e.identity()))
        }
        rafraichirMoteur()
    }

    private fun ajouterContact(bundle: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val propre = bundle.trim()
        if (propre.isEmpty()) { log("Colle d'abord le bundle du pair"); return }
        e.addContactJson(propre)
        val id = JSONObject(propre).getString("identity")
        if (dest == null) {
            dest = id
            log("Contact ajouté, destinataire par défaut : " + raccourci(id))
        } else {
            log("Contact ajouté : " + raccourci(id))
        }
    }

    private fun envoyer(texte: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val d = dest
        if (d == null) { log("Ajoute d'abord le bundle du pair"); return }
        if (texte.isBlank()) { return }
        val enveloppe = e.sendTextHex(d, texte, maintenant())
        copier("enveloppe hex", enveloppe)
        log("Envoyé (enveloppe copiée, colle-la chez le pair) : " + texte)
    }

    private fun recevoir(enveloppeHex: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val propre = enveloppeHex.trim()
        if (propre.isEmpty()) { log("Colle d'abord une enveloppe hex"); return }
        e.receive(propre.unhex(), maintenant())
        val msgs = e.pendingMessages(maintenant())
        if (msgs.isEmpty()) {
            log("Enveloppe déchiffrée mais aucun message en attente")
        }
        for (m in msgs) {
            log("Reçu de " + raccourci(m.sender) + " : " + m.text)
            e.acknowledge(m.id)
        }
    }

    private fun buildUi() {
        val defile = ScrollView(this)
        val colonne = LinearLayout(this)
        colonne.orientation = LinearLayout.VERTICAL
        colonne.setPadding(32, 32, 32, 32)
        defile.addView(colonne)

        identiteView = TextView(this)
        identiteView.textSize = 14f
        identiteView.typeface = Typeface.MONOSPACE

        bundleView = EditText(this)
        bundleView.hint = "Mon bundle (JSON)"
        bundleView.textSize = 11f
        bundleView.typeface = Typeface.MONOSPACE
        bundleView.minLines = 4
        bundleView.setSingleLine(false)

        logView = TextView(this)
        logView.textSize = 13f
        logView.typeface = Typeface.MONOSPACE

        val champBundle = champ("Coller le bundle du pair (JSON)", mono = true)
        val champMessage = champ("Message à chiffrer")
        val champEnveloppe = champ("Coller l'enveloppe hex reçue", mono = true)

        colonne.addView(bouton("Nouveau moteur (clés aléatoires)") {
            val e = DringEngine.new()
            engine = e
            dest = null
            prefs().edit()
                .putString("identity", Base64.getEncoder().encodeToString(e.identitySecret()))
                .putString("dh", Base64.getEncoder().encodeToString(e.dhSecret()))
                .apply()
            rafraichirMoteur()
            log("Nouveau moteur, identité : " + raccourci(e.identity()))
        })
        colonne.addView(identiteView)
        colonne.addView(bouton("Copier mon bundle") {
            val e = engine
            if (e == null) { log("Crée d'abord un moteur") } else { copier("bundle", e.bundleJson()) }
        })
        colonne.addView(bundleView)
        colonne.addView(champBundle)
        colonne.addView(bouton("Ajouter le contact") {
            ajouterContact(champBundle.text.toString())
        })
        colonne.addView(champMessage)
        colonne.addView(bouton("Chiffrer (copie l'enveloppe hex)") {
            envoyer(champMessage.text.toString())
        })
        colonne.addView(champEnveloppe)
        colonne.addView(bouton("Déchiffrer l'enveloppe") {
            recevoir(champEnveloppe.text.toString())
        })
        colonne.addView(logView)

        setContentView(defile)
    }
}
