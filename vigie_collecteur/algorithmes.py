"""Le catalogue des algorithmes que le collecteur sait reconnaître.

Famille :
- « vulnerable » : cassable par un ordinateur quantique (algorithme de Shor) ;
- « post-quantique » : normalisé par le NIST (FIPS 203, 204, 205) ;
- « hybride » : échange classique et ML-KEM combinés ;
- « faible » : déjà déconseillé, sans ordinateur quantique.

Les OID sont ceux du registre du NIST (CSOR) pour les algorithmes
post-quantiques, et des RFC 8017, 5480 et 8410 pour les autres.
"""
import re
from dataclasses import dataclass

VULNERABLE, POST_QUANTIQUE, HYBRIDE, FAIBLE = "vulnerable", "post-quantique", "hybride", "faible"


@dataclass(frozen=True)
class Algorithme:
    cle: str
    nom: str
    primitive: str      # valeurs de CycloneDX 1.6 : pke, signature, key-agree, kem, hash…
    famille: str
    motifs: tuple = ()
    oid: str = ""

    @property
    def niveau_quantique(self):
        """nistQuantumSecurityLevel de CycloneDX : 0 si cassable par Shor.
        Le niveau d'un algorithme post-quantique dépend du jeu de paramètres,
        que le code ne dit pas toujours : il n'est pas donné."""
        return 0 if self.famille == VULNERABLE else None


def _nomme(nom):
    """Le nom en minuscules, seul entre guillemets : `generateKeyPair('rsa', …)` de Node.
    Sans guillemets, `rsa` peut être n'importe quelle variable."""
    return rf"(?P<_g>['\"`]){nom}(?P=_g)"


CATALOGUE = (
    Algorithme("rsa", "RSA", "pke", VULNERABLE,
               (r"\bRSA", r"\bcrypto/rsa\b", r"\brsa\.", r"\brsa::", _nomme("rsa(?:-pss)?"), r"\b[RP]S(?:256|384|512)\b",
                r"\bOPENSSL_KEYTYPE_RSA\b", r"\bkSecAttrKeyTypeRSA\b", r"\b_RSA\."), "1.2.840.113549.1.1.1"),
    Algorithme("ecdsa", "ECDSA", "signature", VULNERABLE,
               (r"\bECDSA", r"\becdsa\b", r"\bcrypto/ecdsa\b", r"\bECDsa", r"\bES(?:256K?|384|512)\b",
                r"\bP(?:256|384|521)\.Signing\b"), "1.2.840.10045.2.1"),
    Algorithme("ecdh", "ECDH", "key-agree", VULNERABLE,
               (r"\bECDHE?\b", r"\bECDH_", r"\becdh\b", r"\bcrypto/ecdh\b", r"\bECDiffieHellman",
                r"\bP(?:256|384|521)\.KeyAgreement\b")),
    Algorithme("ed25519", "Ed25519", "signature", VULNERABLE,
               # La signature de libsodium (crypto_sign) est Ed25519.
               (r"\b[Ee][Dd]25519(?:\b|_dalek\b)", r"\bsodium[_.]crypto_sign",
                r"\bCurve25519\.Signing\b"), "1.3.101.112"),
    Algorithme("x25519", "X25519", "key-agree", VULNERABLE,
               # Les échanges de clés de libsodium (crypto_box, crypto_kx, crypto_scalarmult) sont en X25519.
               (r"\b[Xx]25519(?:\b|_dalek\b)", r"\b[Cc]urve25519\b(?!\.Signing\b)",
                r"\bsodium[_.]crypto_(?:box|kx|scalarmult(?!_ristretto))"), "1.3.101.110"),
    Algorithme("ec", "Courbe elliptique (usage non précisé)", "unknown", VULNERABLE,
               (r"\bOPENSSL_KEYTYPE_EC\b", r"\bPKey::EC\b", r"\bECCurve\b", r"\bgetInstance\(\s*\"EC\"",
                r"\b(?:prime256v1|secp256[kr]1|secp384r1|secp521r1)\b", r"\belliptic\.P\d", r"\bkSecAttrKeyTypeEC")),
    Algorithme("dh", "Diffie-Hellman (corps finis)", "key-agree", VULNERABLE,
               (r"\bDH_", r"\bDHE-", r"\b[Dd]iffie[-_]?[Hh]ellman", r"\bffdhe\d",
                r"\bOPENSSL_KEYTYPE_DH\b", r"\bopenssl_dh_compute_key\b", r"\bPKey::DH\b")),
    Algorithme("dsa", "DSA", "signature", VULNERABLE,
               (r"(?<![\w-])DSA(?:\b(?!-\d)|_)", r"\bcrypto/dsa\b", _nomme("dsa"),
                r"\bDSACryptoServiceProvider\b", r"\bOPENSSL_KEYTYPE_DSA\b"), "1.2.840.10040.4.1"),
    Algorithme("x25519mlkem768", "X25519MLKEM768", "kem", HYBRIDE,
               (r"X25519MLKEM768", r"x25519mlkem768", r"SecP256r1MLKEM768", r"X25519Kyber768")),
    # L'extension Swift s'appelle XWingMLKEM768X25519 : ce n'est pas le groupe TLS X25519MLKEM768.
    Algorithme("x-wing", "X-Wing (ML-KEM-768 et X25519)", "kem", HYBRIDE,
               (r"(?:\b|_)[Xx][Ww]ing", r"\bX-Wing\b")),
    Algorithme("ml-kem", "ML-KEM", "kem", POST_QUANTIQUE,
               (r"\bML[-_]?KEM", r"\bMLKem", r"\bmlkem", r"\b(?:libcrux_)?ml_kem", r"\b[Kk]yber")),
    Algorithme("ml-dsa", "ML-DSA", "signature", POST_QUANTIQUE,
               (r"\bML[-_]?DSA", r"\bMLDsa", r"\bmldsa", r"\b(?:libcrux_)?ml_dsa", r"\b[Dd]ilithium")),
    Algorithme("slh-dsa", "SLH-DSA", "signature", POST_QUANTIQUE,
               (r"\bSLH[-_]?DSA", r"\bSlhDsa", r"\bslh_?dsa", r"\b[Ss][Pp][Hh][Ii][Nn][Cc][Ss]")),
    Algorithme("md5", "MD5", "hash", FAIBLE, (r"\b[Mm][Dd]5\b", r"\bMD5_",
                                                    r"\bMD5(?:CryptoServiceProvider|Cng)\b", r"\bOPENSSL_ALGO_MD5\b"), "1.2.840.113549.2.5"),
    Algorithme("sha-1", "SHA-1", "hash", FAIBLE,
               (r"\bSHA-?1\b", r"\bsha1\b", r"\bSHA1(?:_|with)", r"\bsha_1\b",
                r"\bSHA1(?:CryptoServiceProvider|Managed|Cng)\b", r"\bOPENSSL_ALGO_SHA1\b"), "1.3.14.3.2.26"),
    Algorithme("3des", "DES et 3DES", "block-cipher", FAIBLE,
               (r"\b(?:3DES|TripleDES|DESede)\b", r"\bDES[-_](?:EDE|CBC|ECB|ede|cbc|ecb)", r"\bDES_\w",
                r"\b(?:Triple)?DES(?:CryptoServiceProvider|Cng)\b")),
    Algorithme("rc4", "RC4", "stream-cipher", FAIBLE, (r"\b(?:RC4|rc4|ARC4|ARCFOUR|arcfour)\b",)),
)
PAR_CLE = {a.cle: a for a in CATALOGUE}

# Les algorithmes des certificats, par OID (clé publique et signature).
OID_SIGNATURE = {
    "1.2.840.113549.1.1.5": "sha-1",       # sha1WithRSAEncryption : RSA et SHA-1
    "1.2.840.113549.1.1.4": "md5",         # md5WithRSAEncryption
    "1.2.840.10045.4.1": "sha-1",          # ecdsa-with-SHA1
}
OID_SIGNATURE_RSA = {"1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.10",
                     "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"}
OID_SIGNATURE_ECDSA = {"1.2.840.10045.4.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"}
OID_ML_DSA = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
              "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
OID_SLH_DSA = {f"2.16.840.1.101.3.4.3.{n}" for n in range(20, 32)}
OID_ML_KEM = {"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
              "2.16.840.1.101.3.4.4.3": "ML-KEM-1024"}
COURBES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}


def selon_oid(oid):
    """La clé du catalogue et le jeu de paramètres d'un OID de clé ou de signature."""
    if oid == "1.2.840.113549.1.1.1" or oid in OID_SIGNATURE_RSA:
        return "rsa", ""
    if oid == "1.2.840.10045.2.1" or oid in OID_SIGNATURE_ECDSA:
        return "ecdsa", ""
    for cle in ("ed25519", "x25519", "dsa"):
        if oid == PAR_CLE[cle].oid:
            return cle, ""
    if oid in OID_ML_DSA:
        return "ml-dsa", OID_ML_DSA[oid]
    if oid in OID_SLH_DSA:
        return "slh-dsa", ""
    if oid in OID_ML_KEM:
        return "ml-kem", OID_ML_KEM[oid]
    return None, ""


EXTENSIONS_LUES = frozenset({
    ".py", ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".groovy", ".js", ".jsx", ".ts", ".tsx",
    ".mjs", ".cjs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".vb", ".fs", ".fsx", ".fsi", ".php", ".rb", ".swift",
    ".m", ".mm", ".dart", ".ex", ".exs", ".erl", ".conf", ".cnf", ".properties",
})

MOTIFS = tuple((a.cle, re.compile("|".join(a.motifs))) for a in CATALOGUE if a.motifs)


def dans_la_ligne(ligne):
    """Les clés du catalogue que nomme une ligne de code."""
    return [cle for cle, motif in MOTIFS if motif.search(ligne)]


def motifs_du_texte(texte):
    """Les motifs qui servent dans ce fichier : la plupart n'y nomment aucun algorithme, inutile de relire ses lignes."""
    return tuple((cle, motif) for cle, motif in MOTIFS if motif.search(texte))


def positions_dans_la_ligne(ligne, motifs=MOTIFS):
    """Pour chaque clé que nomme la ligne, les positions où elle apparaît."""
    trouvees = {}
    for cle, motif in motifs:
        positions = [m.start() for m in motif.finditer(ligne)]
        if positions:
            trouvees[cle] = positions
    return trouvees
