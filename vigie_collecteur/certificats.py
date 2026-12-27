"""Les certificats X.509 du dépôt : algorithme de la clé publique et de la signature.

Lecture DER minimale, sans bibliothèque : seuls les champs utiles sont lus.
Une clé privée n'est jamais lue : sa présence est seulement signalée à
l'éditeur, hors du CBOM.
"""
import base64
import re

# « ++ » ne revient jamais en arrière : un faux certificat plein de lignes vides se lit en un seul passage.
PEM_CERTIFICAT = re.compile(rb"-----BEGIN CERTIFICATE-----\s([A-Za-z0-9+/=\s]++)-----END CERTIFICATE-----")
PEM_CLE_PRIVEE = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der", ".key"})
# Magasins de clés (PKCS #12, Java, Bouncy Castle) : chiffrés par un mot de passe, ils contiennent souvent
# une clé privée. Jamais ouverts, seulement signalés.
EXTENSIONS_MAGASIN = frozenset({".p12", ".pfx", ".jks", ".jceks", ".bks", ".bcfks", ".keystore", ".truststore"})
# Un fichier d'au moins autant de certificats est un magasin d'autorités publiques (« ca-bundle.crt »),
# pas les certificats du produit.
AUTORITES_MIN = 20
EXTENSIONS_DER = frozenset({".der", ".cer", ".crt"})


class DerIllisible(ValueError):
    pass


def _element(octets, debut):
    """(étiquette, début du contenu, fin du contenu) de l'élément en `debut`."""
    if debut + 2 > len(octets):
        raise DerIllisible("élément tronqué")
    etiquette, longueur, curseur = octets[debut], octets[debut + 1], debut + 2
    if longueur & 0x80:
        nombre = longueur & 0x7F
        if nombre == 0 or nombre > 4 or curseur + nombre > len(octets):
            raise DerIllisible("longueur illisible")
        longueur = int.from_bytes(octets[curseur:curseur + nombre], "big")
        curseur += nombre
    if curseur + longueur > len(octets):
        raise DerIllisible("contenu tronqué")
    return etiquette, curseur, curseur + longueur


def _enfants(octets, debut, fin):
    curseur = debut
    while curseur < fin:
        etiquette, d, f = _element(octets, curseur)
        yield etiquette, d, f
        curseur = f


def _oid(contenu):
    if not contenu:
        raise DerIllisible("OID vide")
    premier = contenu[0]
    arcs = [min(premier // 40, 2), premier - 40 * min(premier // 40, 2)]
    valeur = 0
    for o in contenu[1:]:
        valeur = (valeur << 7) | (o & 0x7F)
        if not o & 0x80:
            arcs.append(valeur)
            valeur = 0
    return ".".join(map(str, arcs))


def _identifiant_algorithme(octets, debut, fin):
    """AlgorithmIdentifier → (OID, OID du paramètre s'il en est un)."""
    elements = list(_enfants(octets, debut, fin))
    if not elements or elements[0][0] != 0x06:
        raise DerIllisible("identifiant d'algorithme sans OID")
    parametre = ""
    if len(elements) > 1 and elements[1][0] == 0x06:
        parametre = _oid(octets[elements[1][1]:elements[1][2]])
    return _oid(octets[elements[0][1]:elements[0][2]]), parametre


def _taille_rsa(octets, debut, fin):
    """La taille en bits du module d'une clé RSA (BIT STRING de la clé publique)."""
    _, d, f = _element(octets, debut + 1)  # après l'octet des bits inutilisés
    entiers = list(_enfants(octets, d, f))
    module = octets[entiers[0][1]:entiers[0][2]].lstrip(b"\x00")
    return len(module) * 8 - (8 - module[0].bit_length()) if module else 0


def lire_certificat(der):
    """{"cle": OID, "parametre": OID de courbe, "taille": bits RSA, "signature": OID}."""
    etiquette, d, f = _element(der, 0)
    if etiquette != 0x30:
        raise DerIllisible("pas une séquence")
    certificat = list(_enfants(der, d, f))
    if len(certificat) < 2 or certificat[0][0] != 0x30:
        raise DerIllisible("certificat incomplet")
    tbs = list(_enfants(der, certificat[0][1], certificat[0][2]))
    if tbs and tbs[0][0] == 0xA0:  # version explicite
        tbs = tbs[1:]
    if len(tbs) < 6:
        raise DerIllisible("tbsCertificate incomplet")
    spki = list(_enfants(der, tbs[5][1], tbs[5][2]))
    cle, parametre = _identifiant_algorithme(der, spki[0][1], spki[0][2])
    signature, _ = _identifiant_algorithme(der, certificat[1][1], certificat[1][2])
    taille = 0
    if cle == "1.2.840.113549.1.1.1" and len(spki) > 1:
        try:
            taille = _taille_rsa(der, spki[1][1], spki[1][2])
        except (DerIllisible, IndexError):
            taille = 0
    return {"cle": cle, "parametre": parametre, "taille": taille, "signature": signature}


def dans_le_fichier(octets, der_brut=False):
    """(certificats lus, nombre illisibles, clé privée présente).

    `der_brut` : le fichier peut être un certificat DER sans enveloppe PEM
    (.der, .cer, .crt). Jamais pour un .key, qui serait une clé privée."""
    lus, illisibles = [], 0
    blocs = []
    for m in PEM_CERTIFICAT.finditer(octets):
        try:
            blocs.append(base64.b64decode(b"".join(m[1].split()), validate=False))
        except ValueError:
            blocs.append(b"")   # base64 tronqué : compté comme illisible
    if not blocs and der_brut and octets[:1] == b"\x30":
        blocs = [octets]
    for bloc in blocs:
        try:
            lus.append(lire_certificat(bloc))
        except (DerIllisible, IndexError):
            illisibles += 1
    return lus, illisibles, bool(PEM_CLE_PRIVEE.search(octets))
