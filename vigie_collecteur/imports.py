"""Les bibliothèques cryptographiques que le code importe.

Une dépendance déclarée dans un fichier de verrouillage peut n'être jamais
chargée ; une bibliothèque standard (le module crypto de Node, Java JCA, la
bibliothèque standard de Go) n'est déclarée nulle part. L'import dit quelle
bibliothèque le code charge, fichier et ligne à l'appui. Il ne dit pas quel
algorithme elle sert, ni que le code qui l'importe est appelé.

Seuls les modules de ce catalogue sont relevés : un module interne de l'éditeur
n'entre jamais dans le CBOM. La lecture est lexicale, langage par langage : un
import dans un commentaire ou dans une chaîne ne compte pas.
"""
import re
from dataclasses import dataclass

PYTHON, JAVASCRIPT, GO, RUST, JAVA, C, PHP, RUBY = "python", "javascript", "go", "rust", "java", "c", "php", "ruby"


@dataclass(frozen=True)
class Bibliotheque:
    cle: str
    nom: str
    purl: str           # sans version : la version se lit dans les dépendances déclarées ; vide pour une bibliothèque standard
    modules: tuple      # (langage, préfixe de module) : « crypto/ » couvre crypto/tls, « nacl » couvre nacl.public


def _modules(langage, *prefixes):
    return tuple((langage, p) for p in prefixes)


CATALOGUE = (
    Bibliotheque("python-cryptography", "cryptography (Python)", "pkg:pypi/cryptography",
                 _modules(PYTHON, "cryptography")),
    Bibliotheque("pynacl", "PyNaCl (libsodium)", "pkg:pypi/pynacl", _modules(PYTHON, "nacl")),
    Bibliotheque("pycryptodome", "PyCryptodome", "pkg:pypi/pycryptodome",
                 _modules(PYTHON, "Crypto", "Cryptodome")),
    Bibliotheque("pyopenssl", "pyOpenSSL", "pkg:pypi/pyopenssl", _modules(PYTHON, "OpenSSL")),
    Bibliotheque("python-ssl", "ssl (bibliothèque standard de Python)", "", _modules(PYTHON, "ssl")),
    Bibliotheque("liboqs-python", "liboqs-python (Open Quantum Safe)", "pkg:pypi/liboqs-python",
                 _modules(PYTHON, "oqs")),
    Bibliotheque("node-crypto", "Module crypto de Node.js", "",
                 _modules(JAVASCRIPT, "crypto", "node:crypto", "tls", "node:tls")),
    Bibliotheque("node-forge", "node-forge", "pkg:npm/node-forge", _modules(JAVASCRIPT, "node-forge")),
    Bibliotheque("tweetnacl", "TweetNaCl.js", "pkg:npm/tweetnacl", _modules(JAVASCRIPT, "tweetnacl")),
    Bibliotheque("libsodium-js", "libsodium.js", "pkg:npm/libsodium-wrappers",
                 _modules(JAVASCRIPT, "libsodium-wrappers", "libsodium-wrappers-sumo")),
    Bibliotheque("noble-curves", "@noble/curves", "pkg:npm/%40noble/curves", _modules(JAVASCRIPT, "@noble/curves")),
    Bibliotheque("noble-post-quantum", "@noble/post-quantum", "pkg:npm/%40noble/post-quantum",
                 _modules(JAVASCRIPT, "@noble/post-quantum")),
    Bibliotheque("jose", "jose (JavaScript)", "pkg:npm/jose", _modules(JAVASCRIPT, "jose")),
    Bibliotheque("crypto-js", "crypto-js", "pkg:npm/crypto-js", _modules(JAVASCRIPT, "crypto-js")),
    Bibliotheque("go-crypto", "Bibliothèque standard de Go (crypto)", "", _modules(GO, "crypto/", "crypto")),
    Bibliotheque("go-x-crypto", "golang.org/x/crypto", "pkg:golang/golang.org/x/crypto",
                 _modules(GO, "golang.org/x/crypto")),
    Bibliotheque("circl", "CIRCL (Cloudflare)", "pkg:golang/github.com/cloudflare/circl",
                 _modules(GO, "github.com/cloudflare/circl")),
    Bibliotheque("ring", "ring", "pkg:cargo/ring", _modules(RUST, "ring")),
    Bibliotheque("rustls", "rustls", "pkg:cargo/rustls", _modules(RUST, "rustls")),
    Bibliotheque("rust-openssl", "openssl (Rust)", "pkg:cargo/openssl", _modules(RUST, "openssl")),
    Bibliotheque("aws-lc-rs", "aws-lc-rs", "pkg:cargo/aws-lc-rs", _modules(RUST, "aws_lc_rs")),
    Bibliotheque("sodiumoxide", "sodiumoxide (libsodium)", "pkg:cargo/sodiumoxide", _modules(RUST, "sodiumoxide")),
    Bibliotheque("rust-oqs", "oqs (Open Quantum Safe, Rust)", "pkg:cargo/oqs", _modules(RUST, "oqs")),
    Bibliotheque("java-jca", "Java JCA et JSSE (bibliothèque standard)", "",
                 _modules(JAVA, "javax.crypto", "java.security", "javax.net.ssl")),
    Bibliotheque("bouncy-castle", "Bouncy Castle", "", _modules(JAVA, "org.bouncycastle")),
    Bibliotheque("openssl", "OpenSSL (ou une bibliothèque compatible : BoringSSL, LibreSSL)", "",
                 _modules(C, "openssl/")),
    Bibliotheque("libsodium", "libsodium", "", _modules(C, "sodium.h", "sodium/")),
    Bibliotheque("mbedtls", "Mbed TLS", "", _modules(C, "mbedtls/", "psa/crypto.h")),
    Bibliotheque("botan", "Botan", "", _modules(C, "botan/")),
    Bibliotheque("wolfssl", "wolfSSL", "", _modules(C, "wolfssl/")),
    Bibliotheque("gnutls", "GnuTLS", "", _modules(C, "gnutls/")),
    Bibliotheque("liboqs", "liboqs (Open Quantum Safe)", "", _modules(C, "oqs/")),
    Bibliotheque("phpseclib", "phpseclib", "pkg:composer/phpseclib/phpseclib", _modules(PHP, "phpseclib3", "phpseclib")),
    Bibliotheque("halite", "Halite (Paragon IE)", "pkg:composer/paragonie/halite", _modules(PHP, "ParagonIE\\Halite")),
    Bibliotheque("defuse-php-encryption", "defuse/php-encryption", "pkg:composer/defuse/php-encryption",
                 _modules(PHP, "Defuse\\Crypto")),
    Bibliotheque("ruby-openssl", "openssl (Ruby)", "", _modules(RUBY, "openssl")),
    Bibliotheque("rbnacl", "RbNaCl (libsodium)", "pkg:gem/rbnacl", _modules(RUBY, "rbnacl")),
)
PAR_CLE = {b.cle: b for b in CATALOGUE}

LANGAGES = {
    ".py": PYTHON,
    **dict.fromkeys((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"), JAVASCRIPT),
    ".go": GO,
    ".rs": RUST,
    **dict.fromkeys((".java", ".kt", ".kts", ".scala", ".groovy"), JAVA),
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm"), C),
    ".php": PHP,
    ".rb": RUBY,
}

# Chaque motif capture le mot-clé (groupe « cle ») et le module (groupe « module ») ;
# le contexte se lit à la position du mot-clé, pas du module, souvent écrit entre guillemets.
_SEPARATEUR = {PYTHON: ".", JAVASCRIPT: "/", GO: "/", RUST: "::", JAVA: ".", C: "/", PHP: "\\", RUBY: "/"}
MOTIFS = {
    PYTHON: (re.compile(r"^\s*(?P<cle>import)\s+(?P<module>[\w.]+(?:\s*,\s*[\w.]+)*)"),
             re.compile(r"^\s*(?P<cle>from)\s+(?P<module>[\w.]+)\s+import\b")),
    JAVASCRIPT: (re.compile(r"(?<![\w$.])(?P<cle>from)\s*['\"](?P<module>[^'\"]+)['\"]"),
                 re.compile(r"(?<![\w$.])(?P<cle>import)\s*\(?\s*['\"](?P<module>[^'\"]+)['\"]"),
                 re.compile(r"(?<![\w$.])(?P<cle>require)\s*\(\s*['\"](?P<module>[^'\"]+)['\"]\s*\)")),
    GO: (re.compile(r"^\s*(?P<cle>import)\s+(?:[\w.]+\s+)?\"(?P<module>[^\"]+)\""),),
    RUST: (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?P<cle>use)\s+(?:::)?(?P<module>\w+)"),
           re.compile(r"^\s*(?P<cle>extern\s+crate)\s+(?P<module>\w+)")),
    JAVA: (re.compile(r"^\s*(?P<cle>import)\s+(?:static\s+)?(?P<module>[\w.]+)"),),
    C: (re.compile(r"^\s*(?P<cle>#\s*(?:include|import))\s*[<\"](?P<module>[^>\"]+)[>\"]"),),
    PHP: (re.compile(r"^\s*(?P<cle>use)\s+(?:function\s+|const\s+)?\\?(?P<module>[\w\\]+)"),),
    RUBY: (re.compile(r"^\s*(?P<cle>require)\s*\(?\s*['\"](?P<module>[^'\"]+)['\"]"),),
}
# Un bloc « import ( … ) » de Go : chaque chemin du bloc est un import.
BLOC_GO = re.compile(r"^\s*import\s*\($")
CHEMIN_GO = re.compile(r"^\s*(?:[\w.]+\s+)?\"(?P<module>[^\"]+)\"")


def _couvre(prefixe, module, separateur):
    """« crypto/ » couvre crypto/tls ; « sodium.h » ne couvre que lui-même ;
    « nacl » couvre nacl et nacl.public, pas naclx."""
    if prefixe.endswith(separateur):
        return module.startswith(prefixe)
    if prefixe.endswith(".h"):
        return module == prefixe
    return module == prefixe or module.startswith(prefixe + separateur)


def bibliotheque(langage, module):
    """La clé du catalogue d'un module importé, ou None pour un module hors catalogue."""
    separateur = _SEPARATEUR[langage]
    for b in CATALOGUE:
        for langue, prefixe in b.modules:
            if langue == langage and _couvre(prefixe, module, separateur):
                return b.cle
    return None


def dans_le_texte(lignes, extension):
    """Les imports du catalogue : [(clé, ligne de l'import, (ligne, colonne) du mot-clé)].

    Le mot-clé situe le contexte : un chemin d'un bloc « import ( … ) » de Go
    est sur sa propre ligne, son mot-clé sur la ligne qui ouvre le bloc."""
    langage = LANGAGES.get(extension)
    if not langage:
        return []
    trouves = []
    bloc_go = None
    for numero, ligne in enumerate(lignes, 1):
        if bloc_go:
            if ligne.strip().startswith(")"):
                bloc_go = None
            else:
                chemin = CHEMIN_GO.match(ligne)
                cle = chemin and bibliotheque(GO, chemin["module"])
                if cle:
                    trouves.append((cle, numero, bloc_go))
            continue
        if langage == GO and BLOC_GO.match(ligne):
            bloc_go = (numero, ligne.index("import"))
            continue
        for motif in MOTIFS[langage]:
            for m in motif.finditer(ligne):
                modules = m["module"].split(",") if langage == PYTHON else [m["module"]]
                for module in modules:
                    cle = bibliotheque(langage, module.strip())
                    if cle:
                        trouves.append((cle, numero, (numero, m.start("cle"))))
    return trouves
