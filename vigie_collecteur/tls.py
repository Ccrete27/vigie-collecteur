"""La configuration TLS livrée : versions, suites et groupes, tels que les
fichiers de configuration les écrivent.

Quatre sources sont lues : nginx (ssl_protocols, ssl_ciphers, ssl_ecdh_curve,
ssl_conf_command), Apache (SSLProtocol, SSLCipherSuite, SSLOpenSSLConfCmd),
openssl.cnf (MinProtocol, MaxProtocol, CipherString, Ciphersuites, Groups,
Curves) et java.security (jdk.tls.disabledAlgorithms, jdk.tls.namedGroups).

Rien n'est déduit des valeurs par défaut d'un logiciel : une version n'est dite
activée que si le fichier l'écrit (ou la place au-dessus de MinProtocol et sous
MaxProtocol), refusée que si le fichier la retire (ou la place hors des bornes). « all » chez Apache est noté tel quel :
toutes les versions que la bibliothèque connaît, sauf celles retirées.
Les réglages d'une même source dans un même fichier sont réunis.
"""
import os
import re
from dataclasses import dataclass, field

NGINX, APACHE, OPENSSL, JAVA = "nginx", "apache", "openssl", "java"
LIBELLES = {NGINX: "nginx", APACHE: "Apache", OPENSSL: "OpenSSL", JAVA: "Java"}

#: Les versions, de la plus ancienne à la plus récente, sous leur nom OpenSSL.
VERSIONS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_PAR_MINUSCULE = {v.lower(): v for v in VERSIONS}
_PAR_MINUSCULE["tlsv1.0"] = "TLSv1"
#: Le numéro que CycloneDX met dans protocolProperties.version.
NUMEROS = {"TLSv1": "1.0", "TLSv1.1": "1.1", "TLSv1.2": "1.2", "TLSv1.3": "1.3"}

EXTENSIONS = frozenset({".conf", ".cnf", ".security"})
#: Un fichier sans extension n'est lu que dans ces dossiers (sites nginx, Apache).
DOSSIERS = frozenset({"sites-available", "sites-enabled", "conf.d", "nginx", "apache2", "httpd"})


@dataclass
class Reglage:
    source: str
    fichier: str
    lignes: list = field(default_factory=list)
    versions: list = field(default_factory=list)           # activées, écrites dans le fichier
    versions_refusees: list = field(default_factory=list)
    toutes_versions: bool = False                          # « all » chez Apache
    suites: list = field(default_factory=list)
    exclus: list = field(default_factory=list)             # suites ou algorithmes retirés
    groupes: list = field(default_factory=list)

    def _ajouter(self, liste, valeurs):
        for v in valeurs:
            if v and v not in liste:
                liste.append(v)


def candidat(relatif):
    *dossiers, nom = relatif.split("/")
    extension = os.path.splitext(nom)[1].lower()
    if extension in EXTENSIONS:
        return True
    return not extension and any(d.lower() in DOSSIERS for d in dossiers)


def version(jeton):
    return _PAR_MINUSCULE.get(jeton.strip().lower())


def _liste(valeur, separateurs=":"):
    valeur = valeur.strip().strip("'\"")
    return [j for j in re.split(f"[{re.escape(separateurs)}\\s]+", valeur) if j]


def _suites(reglage, jetons):
    for j in jetons:
        if j[0] in "!-":
            reglage._ajouter(reglage.exclus, [j[1:]])
        else:
            reglage._ajouter(reglage.suites, [j.lstrip("+")])


def _sans_commentaire(ligne, marques="#"):
    for i, car in enumerate(ligne):
        if car in marques and (i == 0 or ligne[i - 1].isspace()):
            return ligne[:i]
    return ligne


def _commande_openssl(reglage, nom, valeur, numero, bornes):
    """Une commande de configuration OpenSSL (openssl.cnf, SSLOpenSSLConfCmd, ssl_conf_command)."""
    nom = nom.lower()
    if nom in ("minprotocol", "maxprotocol"):
        v = version(valeur.strip().strip("'\""))
        if not v:
            return False
        bornes[nom] = v
    elif nom in ("cipherstring", "ciphersuites"):
        _suites(reglage, _liste(valeur))
    elif nom in ("groups", "curves"):
        reglage._ajouter(reglage.groupes, _liste(valeur))
    else:
        return False
    reglage.lignes.append(numero)
    return True


def _fermer_bornes(reglage, bornes):
    """MinProtocol et MaxProtocol : ce qui est hors des bornes est refusé. Les versions
    activées ne sont dites que si le minimum est écrit : sans lui, le plancher est celui
    de la bibliothèque, que le fichier ne dit pas."""
    bas, haut = bornes.get("minprotocol"), bornes.get("maxprotocol")
    i_bas = VERSIONS.index(bas) if bas else 0
    i_haut = VERSIONS.index(haut) if haut else len(VERSIONS) - 1
    if bas:
        reglage._ajouter(reglage.versions, VERSIONS[i_bas:i_haut + 1])
        reglage._ajouter(reglage.versions_refusees, VERSIONS[:i_bas])
    if haut:
        reglage._ajouter(reglage.versions_refusees, VERSIONS[i_haut + 1:])


# Une instruction nginx finit par « ; » ; « { » et « } » ferment l'en-tête d'un bloc.
_FIN_NGINX = re.compile(r"([;{}])")


def _nginx(lignes, fichier):
    reglage, bornes = Reglage(NGINX, fichier), {}
    instruction, debut = "", 0
    for numero, ligne in enumerate(lignes, 1):
        reste = _sans_commentaire(ligne)
        while reste:
            if not instruction.strip():
                debut = numero
            avant, fin, reste = [*_FIN_NGINX.split(reste, 1), "", ""][:3]
            instruction += " " + avant
            if not fin:
                break
            mots, instruction = instruction.split(None, 1), ""
            if len(mots) < 2:
                continue
            nom, valeur = mots[0].lower(), mots[1]
            if nom == "ssl_protocols":
                reglage._ajouter(reglage.versions, [v for v in map(version, valeur.split()) if v])
                reglage.lignes.append(debut)
            elif nom == "ssl_ciphers":
                _suites(reglage, _liste(valeur))
                reglage.lignes.append(debut)
            elif nom == "ssl_ecdh_curve":
                reglage._ajouter(reglage.groupes, [g for g in _liste(valeur) if g.lower() != "auto"])
                reglage.lignes.append(debut)
            elif nom == "ssl_conf_command":
                commande = valeur.split(None, 1)
                if len(commande) == 2:
                    _commande_openssl(reglage, commande[0], commande[1], debut, bornes)
    _fermer_bornes(reglage, bornes)
    return reglage


def _apache(lignes, fichier):
    reglage, bornes = Reglage(APACHE, fichier), {}
    for numero, ligne in enumerate(lignes, 1):
        mots = _sans_commentaire(ligne).split(None, 1)
        if len(mots) < 2:
            continue
        nom, valeur = mots[0].lower(), mots[1]
        if nom == "sslprotocol":
            for jeton in valeur.split():
                signe, nu = (jeton[0], jeton[1:]) if jeton[0] in "+-" else ("+", jeton)
                if nu.lower() == "all":
                    reglage.toutes_versions = signe == "+"
                elif version(nu):
                    reglage._ajouter(reglage.versions if signe == "+" else reglage.versions_refusees, [version(nu)])
            reglage.lignes.append(numero)
        elif nom == "sslciphersuite":
            jetons = valeur.split(None, 1)
            if len(jetons) == 2 and jetons[0].upper() in ("SSL", "TLSV1.3"):
                valeur = jetons[1]
            _suites(reglage, _liste(valeur))
            reglage.lignes.append(numero)
        elif nom == "sslopensslconfcmd":
            commande = valeur.split(None, 1)
            if len(commande) == 2:
                _commande_openssl(reglage, commande[0], commande[1], numero, bornes)
    _fermer_bornes(reglage, bornes)
    return reglage


def _openssl(lignes, fichier):
    reglage, bornes = Reglage(OPENSSL, fichier), {}
    for numero, ligne in enumerate(lignes, 1):
        nom, egal, valeur = _sans_commentaire(ligne, "#;").partition("=")
        if egal:
            _commande_openssl(reglage, nom.strip(), valeur, numero, bornes)
    _fermer_bornes(reglage, bornes)
    return reglage


def _proprietes_java(lignes):
    """Les propriétés d'un fichier java.security, lignes continuées par « \\ » réunies."""
    courante, debut = "", 0
    for numero, ligne in enumerate(lignes, 1):
        if not courante:
            if ligne.lstrip().startswith(("#", "!")):
                continue
            debut = numero
        texte = ligne.strip()
        if texte.endswith("\\"):
            courante += texte[:-1] + " "
            continue
        courante += texte
        nom, egal, valeur = courante.partition("=")
        courante = ""
        if egal:
            yield nom.strip(), valeur.strip(), debut


def _java(lignes, fichier):
    reglage = Reglage(JAVA, fichier)
    for nom, valeur, numero in _proprietes_java(lignes):
        if nom == "jdk.tls.disabledAlgorithms":
            for jeton in (j.strip() for j in valeur.split(",")):
                if version(jeton):
                    reglage._ajouter(reglage.versions_refusees, [version(jeton)])
                elif jeton:
                    reglage._ajouter(reglage.exclus, [jeton])
            reglage.lignes.append(numero)
        elif nom == "jdk.tls.namedGroups":
            reglage._ajouter(reglage.groupes, [g.strip() for g in valeur.strip("\"'").split(",") if g.strip()])
            reglage.lignes.append(numero)
    return reglage


def dans_le_fichier(relatif, texte):
    """Les réglages TLS d'un fichier : au plus un par source, seulement s'il en a."""
    lignes = texte.splitlines()
    nom = relatif.rsplit("/", 1)[-1].lower()
    extension = os.path.splitext(nom)[1]
    if extension == ".security":
        lecteurs = (_java,)
    elif extension == ".cnf":
        lecteurs = (_openssl,)
    else:
        lecteurs = (_nginx, _apache)
    return [r for r in (lire(lignes, relatif) for lire in lecteurs) if r.lignes]
