package fr.dring.test

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.Configuration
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
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import uniffi.dring_android.DringEngine
import uniffi.dring_android.DringP2p
import uniffi.dring_android.P2pEvent
import uniffi.dring_android.DringRelay
import uniffi.dring_android.RelayEvent
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build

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
    private var p2p: DringP2p? = null
    private var relais: DringRelay? = null
    private var drainActif = false
    private val handler = Handler(Looper.getMainLooper())

    // Transport Wi-Fi Direct (sans Internet ni box).
    private var wifiDirect: WifiDirectTransport? = null
    private var wifiEnAttente = false
    private var nomPairEnAttente = ""

    // Thème actif (palette + mode), persistés dans les préférences.
    private val themes = listOf("Dring", "Signal", "Discord", "WhatsApp", "Telegram")
    private val modes = listOf("Système", "Clair", "Sombre")
    private lateinit var racine: LinearLayout
    private val boutonsChoix = mutableMapOf<String, Button>()
    private var themeActif = "Dring"
    private var modeActif = "Système"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        System.loadLibrary("dring_android")
        themeActif = prefs().getString("theme", "Dring") ?: "Dring"
        modeActif = prefs().getString("mode", "Système") ?: "Système"
        buildUi()
        chargerMoteur()
    }

    override fun onResume() {
        super.onResume()
        // Le mode système a pu changer pendant que l'app était en fond.
        if (::racine.isInitialized) appliquerTheme()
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

    /** Dernier snapshot écrit (déduplication des écritures). */
    private var dernierSnapshot: ByteArray? = null

    /** Persiste l'état complet du moteur (identités, prekeys, sessions,
     * contacts) : au redémarrage, plus besoin de ré-échanger les
     * bundles et les sessions ratchetées continuent. */
    private fun sauverSnapshot() {
        val e = engine ?: return
        try {
            val snap = e.snapshot()
            if (snap.contentEquals(dernierSnapshot)) return
            dernierSnapshot = snap
            prefs().edit()
                .putString("snapshot", Base64.getEncoder().encodeToString(snap))
                .apply()
        } catch (err: Throwable) {
            log("Snapshot non sauvegardé : " + (err.message ?: err.javaClass.simpleName))
        }
    }

    private fun chargerMoteur() {
        val p = prefs()
        val snapshot = p.getString("snapshot", null)
        if (snapshot != null) {
            try {
                engine = DringEngine.fromSnapshot(Base64.getDecoder().decode(snapshot))
                log("Moteur rechargé (état complet), identité : " + raccourci(engine!!.identity()))
                rafraichirMoteur()
                return
            } catch (err: Throwable) {
                log("Snapshot illisible (" + (err.message ?: "?") + ") : repli sur les clés seules")
            }
        }
        val id = p.getString("identity", null)
        val dh = p.getString("dh", null)
        if (id != null && dh != null) {
            engine = DringEngine.fromSecrets(Base64.getDecoder().decode(id), Base64.getDecoder().decode(dh))
            log("Moteur rechargé (clés seules), identité : " + raccourci(engine!!.identity()))
        } else {
            val e = DringEngine()
            engine = e
            p.edit()
                .putString("identity", Base64.getEncoder().encodeToString(e.identitySecret()))
                .putString("dh", Base64.getEncoder().encodeToString(e.dhSecret()))
                .apply()
            log("Premier lancement, identité : " + raccourci(e.identity()))
        }
        // Premier snapshot (ou snapshot régénéré après un repli).
        sauverSnapshot()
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
        sauverSnapshot()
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
        sauverSnapshot()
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
        sauverSnapshot()
    }

    private fun drainerEvenements() {
        val p = p2p ?: return
        for (ev in p.events()) {
            when (ev) {
                is P2pEvent.MessageReceived ->
                    log("[P2P/" + ev.fil + "] " + raccourci(ev.sender) + " : " + ev.text)
                is P2pEvent.PeerDiscovered ->
                    log("[P2P] Pair découvert : " + ev.peerId)
                is P2pEvent.Connected ->
                    log("[P2P] Connecté : " + ev.peerId)
                is P2pEvent.Refused ->
                    log("[P2P] Refusé (" + ev.fil + ") : " + ev.detail)
            }
        }
    }

    private fun boucleDrain() {
        if (!drainActif) return
        try { drainerEvenements() } catch (_: Throwable) { }
        try { drainerRelais() } catch (_: Throwable) { }
        try { sauverSnapshot() } catch (_: Throwable) { }
        handler.postDelayed({ boucleDrain() }, 500)
    }

    private fun demarrerP2p(portTexte: String, fil: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        if (p2p != null) { log("P2P déjà démarré"); return }
        val port = portTexte.trim().toIntOrNull() ?: 4001
        val objet = DringP2p()
        val peerId = objet.start(e, port.toUInt(), listOf(if (fil.isBlank()) "general" else fil.trim()))
        p2p = objet
        drainActif = true
        boucleDrain()
        log("P2P démarré (écoute tcp/" + port + "), PeerId : " + peerId)
        log("Sur le même LAN, l'autre téléphone sera découvert par mDNS. Les messages via P2P sont chiffrés par le moteur (X3DH + Double Ratchet).")
    }

    private fun arreterP2p() {
        drainActif = false
        p2p?.stop()
        p2p = null
        log("P2P arrêté")
    }

    private fun envoyerP2p(texte: String) {
        val p = p2p
        if (p == null) { log("Démarre d'abord le P2P"); return }
        val d = dest
        if (d == null) { log("Ajoute d'abord le bundle du pair"); return }
        if (texte.isBlank()) { return }
        p.publish(d, texte)
        log("Envoyé via P2P : " + texte)
    }

    private fun drainerRelais() {
        val r = relais ?: return
        for (ev in r.events()) {
            when (ev) {
                is RelayEvent.Connected ->
                    log("[Relais] Connecté (canal chiffré Noise XX)")
                is RelayEvent.Disconnected ->
                    log("[Relais] Déconnecté : " + ev.detail)
                is RelayEvent.Pumped ->
                    if (ev.sent > 0u || ev.failed > 0u)
                        log("[Relais] Poussées : " + ev.sent + ", refusées : " + ev.failed)
                is RelayEvent.Delivered -> {
                    log("[Relais] " + ev.count + " enveloppe(s) relevée(s)")
                    afficherRecus("[Relais]")
                }
                is RelayEvent.BundlePublished ->
                    log("[Relais] Bundle publié dans l'annuaire (ajout par identité possible).")
                is RelayEvent.BundleRefused ->
                    log("[Relais] Dépôt du bundle refusé par le relais.")
                is RelayEvent.BundleFetched -> {
                    if (ev.bundle.isEmpty()) {
                        log("[Relais] Aucun bundle pour " + raccourci(ev.identity))
                    } else {
                        try {
                            val e = engine
                            if (e == null) {
                                log("[Relais] Moteur absent")
                            } else {
                                val id = JSONObject(ev.bundle).getString("identity").lowercase()
                                if (id != ev.identity.lowercase()) {
                                    log("[Relais] Bundle reçu ne correspondant pas à l'identité demandée (annuaire falsifié ?)")
                                } else {
                                    e.addContactJson(ev.bundle)
                                    if (dest == null) dest = id
                                    log("[Relais] Contact ajouté depuis l'annuaire : " + raccourci(id))
                                }
                            }
                        } catch (err: Throwable) {
                            log("[Relais] Bundle de l'annuaire illisible : " + (err.message ?: err.javaClass.simpleName))
                        }
                    }
                }
            }
        }
    }

    private fun afficherRecus(prefixe: String) {
        val e = engine ?: return
        val msgs = e.pendingMessages(maintenant())
        for (m in msgs) {
            log(prefixe + " Reçu de " + raccourci(m.sender) + " : " + m.text)
            e.acknowledge(m.id)
        }
    }

    private fun demarrerRelais(url: String, pin: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        if (relais != null) { log("Relais déjà démarré"); return }
        val propre = url.trim()
        if (propre.isEmpty()) { log("Renseigne d'abord l'URL du relais"); return }
        val objet = DringRelay()
        objet.start(e, propre, if (pin.isBlank()) null else pin.trim())
        relais = objet
        drainActif = true
        boucleDrain()
        log("Relais demandé : " + propre)
        log("Le canal est chiffré (Noise XX, pseudonyme éphémère) ; les enveloppes restent chiffrées de bout en bout.")
    }

    private fun arreterRelais() {
        relais?.stop()
        relais = null
        log("Relais arrêté")
    }

    private fun envoyerRelais(texte: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val r = relais
        if (r == null) { log("Connecte d'abord le relais"); return }
        val d = dest
        if (d == null) { log("Ajoute d'abord le bundle du pair"); return }
        if (texte.isBlank()) { return }
        // Le send met l'enveloppe en file (outbox avec backoff) ; le
        // relais la pousse au prochain tour de pompe.
        e.send(d, texte, maintenant())
        r.pump()
        log("Envoyé via le relais : " + texte)
    }

    private fun publierBundleAnnuaire() {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val r = relais
        if (r == null) { log("Connecte d'abord le relais"); return }
        r.publierBundle(e.bundleJson())
        log("Publication du bundle demandée à l'annuaire du relais.")
    }

    private fun chercherBundleAnnuaire(identite: String) {
        val r = relais
        if (r == null) { log("Connecte d'abord le relais"); return }
        val propre = identite.trim().lowercase()
        if (propre.length != 64) { log("Identité : 64 caractères hex attendus"); return }
        r.chercherBundle(propre)
        log("Recherche du bundle demandée pour " + raccourci(propre))
    }

    // ---- Transport Wi-Fi Direct (sans Internet ni box) -----------------------

    private fun permissionsWifiDirect(): List<String> =
        if (Build.VERSION.SDK_INT >= 33) {
            listOf(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    private fun demarrerWifiDirect(nom: String) {
        if (engine == null) { log("Crée d'abord un moteur"); return }
        val manquantes = permissionsWifiDirect().filter {
            checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
        }
        if (manquantes.isNotEmpty()) {
            wifiEnAttente = true
            nomPairEnAttente = nom
            requestPermissions(manquantes.toTypedArray(), 7001)
            return
        }
        brancherWifiDirect(nom)
    }

    private fun brancherWifiDirect(nom: String) {
        if (wifiDirect == null) {
            wifiDirect = WifiDirectTransport(
                this,
                { msg -> runOnUiThread { log("[Wi-Fi Direct] " + msg) } }
            ) { hex -> recevoirWifiDirect(hex) }
        }
        wifiDirect?.nomSouhaite = nom
        wifiDirect?.demarrer()
    }

    private fun arreterWifiDirect() {
        wifiDirect?.arreter()
        wifiDirect = null
        log("[Wi-Fi Direct] Arrêté")
    }

    private fun envoyerWifiDirect(texte: String) {
        val e = engine
        if (e == null) { log("Crée d'abord un moteur"); return }
        val d = dest
        if (d == null) { log("Ajoute d'abord le bundle du pair"); return }
        if (texte.isBlank()) { return }
        val w = wifiDirect
        if (w == null) { log("Démarre d'abord le Wi-Fi Direct"); return }
        val enveloppe = e.sendTextHex(d, texte, maintenant())
        w.envoyer(enveloppe)
        sauverSnapshot()
    }

    /** Enveloppe arrivée par la socket Wi-Fi Direct (UI thread). */
    private fun recevoirWifiDirect(hex: String) {
        val e = engine ?: return
        try {
            e.receive(hex.unhex(), maintenant())
            val msgs = e.pendingMessages(maintenant())
            for (m in msgs) {
                log("[Wi-Fi Direct] Reçu de " + raccourci(m.sender) + " : " + m.text)
                e.acknowledge(m.id)
            }
            if (msgs.isNotEmpty()) sauverSnapshot()
        } catch (err: Throwable) {
            log("[Wi-Fi Direct] Enveloppe illisible : " + (err.message ?: err.javaClass.simpleName))
        }
    }

    override fun onRequestPermissionsResult(
        code: Int,
        permissions: Array<out String>,
        resultats: IntArray
    ) {
        super.onRequestPermissionsResult(code, permissions, resultats)
        if (code == 7001 && wifiEnAttente) {
            wifiEnAttente = false
            if (resultats.isNotEmpty() && resultats[0] == PackageManager.PERMISSION_GRANTED) {
                brancherWifiDirect(nomPairEnAttente)
            } else {
                log("[Wi-Fi Direct] Permission refusée : découverte impossible")
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        wifiDirect?.arreter()
        wifiDirect = null
        drainActif = false
    }

    /** Couleur d'accent de la palette active (esprit du client web). */
    private fun accent(): Int = when (themeActif) {
        "Signal" -> 0xFF3A76F0.toInt()
        "Discord" -> 0xFF5865F2.toInt()
        "WhatsApp" -> 0xFF25D366.toInt()
        "Telegram" -> 0xFF2AABEE.toInt()
        else -> 0xFF1E7D4F.toInt() // Dring : vert sobre
    }

    /** true en mode sombre (choix explicite ou préférence système). */
    private fun sombre(): Boolean = when (modeActif) {
        "Clair" -> false
        "Sombre" -> true
        else ->
            (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
                Configuration.UI_MODE_NIGHT_YES
    }

    /** Rangée horizontale de boutons de choix (thèmes ou modes). */
    private fun rangeeChoix(choix: List<String>, onChoix: (String) -> Unit): LinearLayout {
        val rangee = LinearLayout(this)
        rangee.orientation = LinearLayout.HORIZONTAL
        for (nom in choix) {
            val b = Button(this)
            b.text = nom
            b.textSize = 12f
            b.setPadding(24, 8, 24, 8)
            b.setOnClickListener { onChoix(nom) }
            boutonsChoix[nom] = b
            rangee.addView(b)
        }
        return rangee
    }

    /** Applique la palette active à toutes les vues, puis persiste le choix. */
    private fun appliquerTheme() {
        val sombre = sombre()
        val fond = if (sombre) 0xFF101418.toInt() else 0xFFF5F6F8.toInt()
        val surface = if (sombre) 0xFF1A2028.toInt() else 0xFFFFFFFF.toInt()
        val texte = if (sombre) 0xFFE8ECF1.toInt() else 0xFF111418.toInt()
        val texteSecondaire = if (sombre) 0xFF98A2B0.toInt() else 0xFF5B6470.toInt()
        racine.setBackgroundColor(fond)
        colorier(racine, surface, texte, texteSecondaire)
        // Marqueur de sélection dans les libellés (● actif, ○ inactif).
        for ((nom, b) in boutonsChoix) {
            b.text = (if (nom == themeActif || nom == modeActif) "● " else "○ ") + nom
        }
        prefs().edit().putString("theme", themeActif).putString("mode", modeActif).apply()
    }

    /** Colorie récursivement les vues d'un groupe (EditText avant TextView :
    * EditText est une sous-classe de TextView). */
    private fun colorier(parent: ViewGroup, surface: Int, texte: Int, texteSecondaire: Int) {
        for (i in 0 until parent.childCount) {
            val v = parent.getChildAt(i)
            when (v) {
                is ViewGroup -> colorier(v, surface, texte, texteSecondaire)
                is EditText -> {
                    v.setBackgroundColor(surface)
                    v.setTextColor(texte)
                    v.setHintTextColor(texteSecondaire)
                }
                is Button -> {
                    v.setBackgroundColor(accent())
                    v.setTextColor(0xFFFFFFFF.toInt())
                }
                is TextView -> v.setTextColor(if (v === logView) texteSecondaire else texte)
            }
        }
    }

    private fun buildUi() {
        val defile = ScrollView(this)
        val colonne = LinearLayout(this)
        colonne.orientation = LinearLayout.VERTICAL
        colonne.setPadding(32, 32, 32, 32)
        defile.addView(colonne)
        racine = colonne
        // Thème : palettes et mode d'affichage (persistés, cf. appliquerTheme).
        val titreTheme = TextView(this)
        titreTheme.text = "Thème"
        titreTheme.textSize = 15f
        titreTheme.setPadding(0, 24, 0, 8)
        colonne.addView(titreTheme)
        colonne.addView(rangeeChoix(themes) { t -> themeActif = t; appliquerTheme() })
        colonne.addView(rangeeChoix(modes) { m -> modeActif = m; appliquerTheme() })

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
            val e = DringEngine()
            engine = e
            dest = null
            prefs().edit()
                .putString("identity", Base64.getEncoder().encodeToString(e.identitySecret()))
                .putString("dh", Base64.getEncoder().encodeToString(e.dhSecret()))
                .apply()
            dernierSnapshot = null
            sauverSnapshot()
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

        // Transport P2P (LAN/libp2p) : même moteur, enveloppes 0x30 par gossip.
        val titreP2p = TextView(this)
        titreP2p.text = "Transport P2P (LAN, mDNS + gossip)"
        titreP2p.textSize = 15f
        titreP2p.setPadding(0, 24, 0, 8)
        colonne.addView(titreP2p)
        val champPort = champ("Port TCP (4001)")
        champPort.setText("4001")
        val champFil = champ("Fil (general)")
        champFil.setText("general")
        colonne.addView(champPort)
        colonne.addView(champFil)
        colonne.addView(bouton("Démarrer P2P (LAN)") {
            demarrerP2p(champPort.text.toString(), champFil.text.toString())
        })
        colonne.addView(bouton("Arrêter P2P") { arreterP2p() })
        colonne.addView(bouton("Envoyer via P2P (destinataire = contact)") {
            envoyerP2p(champMessage.text.toString())
        })

        // Transport Wi-Fi Direct (sans Internet ni box) : découverte des
        // pairs, socket TCP dans le groupe, enveloppes chiffrées une par ligne.
        val titreWfd = TextView(this)
        titreWfd.text = "Transport Wi-Fi Direct (sans Internet)"
        titreWfd.textSize = 15f
        titreWfd.setPadding(0, 24, 0, 8)
        colonne.addView(titreWfd)
        val champNomPair = champ("Nom du téléphone pair (vide = premier trouvé)")
        colonne.addView(champNomPair)
        colonne.addView(bouton("Démarrer Wi-Fi Direct (chercher & connecter)") {
            demarrerWifiDirect(champNomPair.text.toString())
        })
        colonne.addView(bouton("Arrêter Wi-Fi Direct") { arreterWifiDirect() })
        colonne.addView(bouton("Envoyer via Wi-Fi Direct (destinataire = contact)") {
            envoyerWifiDirect(champMessage.text.toString())
        })

        // Transport relais (Internet) : WebSocket + Noise XX, enveloppes
        // opaques store-and-forward, boîte aux lettres relevée
        // automatiquement. Débloque smartphone <-> PC (client web).
        val titreRelais = TextView(this)
        titreRelais.text = "Transport relais (Internet, WebSocket + Noise)"
        titreRelais.textSize = 15f
        titreRelais.setPadding(0, 24, 0, 8)
        colonne.addView(titreRelais)
        val champUrl = champ("URL du relais (wss://relais.exemple/ws/relay)")
        val champPin = champ("Clé du relais épinglée (hex 64, optionnel)")
        colonne.addView(champUrl)
        colonne.addView(champPin)
        colonne.addView(bouton("Connecter le relais") {
            demarrerRelais(champUrl.text.toString(), champPin.text.toString())
        })
        colonne.addView(bouton("Déconnecter le relais") { arreterRelais() })
        val champIdentite = champ("Identité du contact (hex 64) — annuaire du relais")
        colonne.addView(champIdentite)
        colonne.addView(bouton("Publier mon bundle dans l'annuaire") {
            publierBundleAnnuaire()
        })
        colonne.addView(bouton("Recevoir le bundle de ce contact (annuaire)") {
            chercherBundleAnnuaire(champIdentite.text.toString())
        })
        colonne.addView(bouton("Envoyer via le relais (destinataire = contact)") {
            envoyerRelais(champMessage.text.toString())
        })
        colonne.addView(logView)

        appliquerTheme()
        setContentView(defile)
    }
}
