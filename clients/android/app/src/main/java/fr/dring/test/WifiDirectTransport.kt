package fr.dring.test

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Looper
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue

/**
 * Transport Wi-Fi Direct (sans Internet ni box) : découverte des pairs via
 * WifiP2pManager, formation du groupe (un des deux téléphones devient
 * propriétaire), puis échange d'enveloppes chiffrées sur une socket TCP
 * locale, une par ligne (hex).
 *
 * Le contenu reste chiffré de bout en bout par le moteur Dring (X3DH +
 * Double Ratchet) : le transport ne fait que porter des octets opaques,
 * comme le LAN libp2p ou le relais.
 *
 * Volontairement minimaliste (v1) : un seul pair, auto-connexion au premier
 * pair découvert (ou au nom saisi), pas de service DNS-SD. Les permissions
 * (appareils à proximité ou localisation) sont demandées par MainActivity.
 * Toutes les méthodes peuvent être appelées depuis l'UI thread ; les
 * callbacks (journal, surEnveloppe) sont rappelés sur l'UI thread.
 */
class WifiDirectTransport(
    private val activity: Activity,
    /** Journal lisible par l'utilisateur (UI thread). */
    private val journal: (String) -> Unit,
    /** Enveloppe hex reçue du pair (UI thread). */
    private val surEnveloppe: (String) -> Unit
) {
    companion object {
        /** Port TCP d'échange dans le groupe Wi-Fi Direct. */
        const val PORT = 4002
    }

    private val manager =
        activity.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var canal: WifiP2pManager.Channel? = null
    private var recepteur: BroadcastReceiver? = null
    private var socket: Socket? = null
    private var serveur: ServerSocket? = null
    private val outbox = ConcurrentLinkedQueue<String>()
    private val verrouSocket = Any()

    @Volatile private var actif = false
    /** Nom du device à privilégier (vide : premier pair trouvé). */
    @Volatile var nomSouhaite: String = ""

    /** Démarre la découverte des pairs et arme le récepteur système. */
    fun demarrer() {
        val m = manager
        if (m == null) {
            journal("Wi-Fi Direct indisponible sur cet appareil")
            return
        }
        if (actif) {
            journal("Wi-Fi Direct déjà actif")
            return
        }
        actif = true
        canal = m.initialize(activity, Looper.getMainLooper(), null)
        enregistrerRecepteur()
        try {
            m.discoverPeers(canal, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    journal("Découverte lancée : les pairs trouvés s'affichent ici")
                }

                override fun onFailure(code: Int) {
                    journal("Découverte impossible (" + raison(code) + ")")
                }
            })
        } catch (err: SecurityException) {
            journal("Permission manquante pour la découverte")
        }
    }

    /** Met une enveloppe (hex) en file ; partie dès la liaison prête. */
    fun envoyer(hex: String) {
        outbox.add(hex)
        journal(
            "Enveloppe mise en file" +
                (if (liaisonPrete()) " (liaison prête)" else " (en attente de connexion…)")
        )
    }

    fun liaisonPrete(): Boolean = socket?.isConnected == true

    /** Coupe tout : sockets, récepteur, groupe Wi-Fi Direct. */
    fun arreter() {
        actif = false
        try {
            recepteur?.let { activity.unregisterReceiver(it) }
        } catch (_: IllegalArgumentException) {
            // déjà désenregistré
        }
        recepteur = null
        synchronized(verrouSocket) {
            try { socket?.close() } catch (_: Throwable) { }
            socket = null
            try { serveur?.close() } catch (_: Throwable) { }
            serveur = null
        }
        val m = manager ?: return
        val c = canal ?: return
        try {
            m.removeGroup(c, object : WifiP2pManager.ActionListener {
                override fun onSuccess() { }

                override fun onFailure(code: Int) { }
            })
        } catch (_: Throwable) {
            // groupe déjà dissous
        }
    }

    // ---- Récepteur système (état Wi-Fi Direct, pairs, connexion) ----------

    private fun enregistrerRecepteur() {
        val filtre = IntentFilter().apply {
            addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_DISCOVERY_CHANGED_ACTION)
        }
        // Diffusions système protégées : pas de flag RECEIVER_EXPORTED requis.
        recepteur = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                when (intent.action) {
                    WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
                        val etat = intent.getIntExtra(WifiP2pManager.EXTRA_WIFI_STATE, -1)
                        if (etat != WifiP2pManager.WIFI_P2P_STATE_ENABLED) {
                            journal("Wi-Fi désactivé : active le Wi-Fi pour continuer")
                        }
                    }

                    WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> listerPairs()
                    WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> verifierConnexion()
                    WifiP2pManager.WIFI_P2P_DISCOVERY_CHANGED_ACTION -> {
                        val enCours =
                            intent.getIntExtra(
                                WifiP2pManager.EXTRA_DISCOVERY_STATE,
                                -1
                            ) == WifiP2pManager.WIFI_P2P_DISCOVERY_STARTED
                        journal("Découverte " + (if (enCours) "en cours" else "terminée"))
                    }
                }
            }
        }
        activity.registerReceiver(recepteur, filtre)
    }

    private fun listerPairs() {
        val m = manager ?: return
        val c = canal ?: return
        try {
            m.requestPeers(c) { pairs: WifiP2pDeviceList ->
                val liste: List<WifiP2pDevice> = pairs.deviceList.toList()
                if (liste.isEmpty()) {
                    journal("Aucun pair : lance aussi la découverte sur l'autre téléphone")
                    return@requestPeers
                }
                for (d in liste) {
                    journal("Pair trouvé : « " + d.deviceName.ifEmpty { "?" } + " » (" + d.deviceAddress + ")")
                }
                val recherche = nomSouhaite.trim()
                val choisi =
                    if (recherche.isEmpty()) {
                        liste.first()
                    } else {
                        liste.firstOrNull { it.deviceName.equals(recherche, ignoreCase = true) }
                    }
                if (choisi == null) {
                    journal("Aucun pair ne correspond à « " + recherche + " »")
                } else if (socket == null && serveur == null) {
                    connecter(choisi)
                }
            }
        } catch (err: SecurityException) {
            journal("Permission manquante pour lister les pairs")
        }
    }

    private fun connecter(device: WifiP2pDevice) {
        val m = manager ?: return
        val c = canal ?: return
        journal("Connexion à « " + device.deviceName.ifEmpty { "?" } + " »…")
        val config = WifiP2pConfig().apply {
            deviceAddress = device.deviceAddress
            wps.setup = WpsInfo.PBC
        }
        try {
            m.connect(c, config, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    journal("Demande de connexion envoyée (accepte l'invitation sur l'autre téléphone si demandé)")
                }

                override fun onFailure(code: Int) {
                    journal("Connexion impossible (" + raison(code) + ")")
                }
            })
        } catch (err: SecurityException) {
            journal("Permission manquante pour se connecter")
        }
    }

    private fun verifierConnexion() {
        val m = manager ?: return
        val c = canal ?: return
        try {
            m.requestConnectionInfo(c) { info: WifiP2pInfo ->
                if (!info.groupFormed) {
                    journal("Groupe non formé (connexion annulée ?)")
                    return@requestConnectionInfo
                }
                ouvrirCanalDonnees(info)
            }
        } catch (err: SecurityException) {
            journal("Permission manquante (infos de connexion)")
        }
    }

    // ---- Liaison données : le propriétaire écoute, l'autre se connecte -----

    private fun ouvrirCanalDonnees(info: WifiP2pInfo) {
        synchronized(verrouSocket) {
            if (socket != null || serveur != null) return
        }
        if (info.isGroupOwner) {
            journal("Groupe formé : propriétaire du groupe, écoute tcp/" + PORT)
            threadServeur()
        } else {
            val adresse: InetAddress = info.groupOwnerAddress
                ?: run {
                    journal("Adresse du propriétaire inconnue")
                    return
                }
            journal(
                "Groupe formé : connexion au propriétaire " +
                    (adresse.hostAddress ?: "?") + ":" + PORT
            )
            threadClient(adresse)
        }
    }

    private fun threadServeur() {
        Thread {
            try {
                val s = ServerSocket(PORT)
                synchronized(verrouSocket) { serveur = s }
                while (actif) {
                    val client = s.accept()
                    journal("Pair connecté (propriétaire)")
                    brancherSockets(client)
                }
            } catch (err: Throwable) {
                if (actif) {
                    journal("Écoute interrompue : " + (err.message ?: err.javaClass.simpleName))
                }
            } finally {
                synchronized(verrouSocket) { serveur = null }
            }
        }.apply { isDaemon = true; start() }
    }

    private fun threadClient(adresse: InetAddress) {
        Thread {
            var dernierErreur = ""
            var essais = 0
            while (actif && essais < 20) {
                essais++
                try {
                    val s = Socket()
                    s.connect(InetSocketAddress(adresse, PORT), 3000)
                    synchronized(verrouSocket) { socket = s }
                    journal("Connecté au propriétaire du groupe")
                    brancherSockets(s)
                    return@Thread
                } catch (err: Throwable) {
                    dernierErreur = err.message ?: err.javaClass.simpleName
                    try {
                        Thread.sleep(1000)
                    } catch (_: InterruptedException) {
                        return@Thread
                    }
                }
            }
            if (actif) {
                journal("Impossible de joindre le propriétaire (" + dernierErreur + ")")
            }
        }.apply { isDaemon = true; start() }
    }

    private fun brancherSockets(s: Socket) {
        synchronized(verrouSocket) {
            try { socket?.close() } catch (_: Throwable) { }
            socket = s
        }
        Thread {
            try {
                val lecteur = BufferedReader(InputStreamReader(s.getInputStream()))
                while (actif) {
                    val ligne = lecteur.readLine() ?: break
                    val propre = ligne.trim()
                    if (propre.isNotEmpty()) {
                        activity.runOnUiThread { surEnveloppe(propre) }
                    }
                }
            } catch (_: Throwable) {
                // socket fermée : log ci-dessous
            }
            journal("Liaison données fermée")
            synchronized(verrouSocket) { if (socket === s) socket = null }
        }.apply { isDaemon = true; start() }
        Thread {
            try {
                val ecrit = PrintWriter(s.getOutputStream(), true)
                while (actif) {
                    val hex = outbox.poll()
                    if (hex == null) {
                        Thread.sleep(100)
                    } else {
                        ecrit.println(hex)
                    }
                }
            } catch (_: Throwable) {
                // socket fermée
            }
        }.apply { isDaemon = true; start() }
    }

    private fun raison(code: Int): String = when (code) {
        WifiP2pManager.P2P_UNSUPPORTED -> "non supporté par l'appareil"
        WifiP2pManager.BUSY -> "système occupé"
        WifiP2pManager.ERROR -> "erreur interne"
        else -> "code " + code
    }
}
