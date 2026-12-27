"""Les bibliothèques cryptographiques que le code importe.

Une dépendance déclarée dans un fichier de verrouillage peut n'être jamais
chargée ; une bibliothèque standard (le module crypto de Node, Java JCA, la
bibliothèque standard de Go) n'est déclarée nulle part. L'import dit quelle
bibliothèque le code charge, fichier et ligne à l'appui. Il ne dit pas quel
algorithme elle sert, ni que le code qui l'importe est appelé.

Seuls les modules de ce catalogue sont relevés : un module interne de l'éditeur
n'entre jamais dans le CBOM. La lecture est lexicale, langage par langage : un
import dans un commentaire ou dans une chaîne ne compte pas.

Trois langages se servent d'une bibliothèque sans l'importer : PHP appelle les
fonctions d'une extension (`openssl_sign(`), Ruby nomme une constante chargée
ailleurs (`OpenSSL::`), Rust écrit le chemin complet (`rsa::pkcs8::`). La
première ligne du fichier qui nomme la bibliothèque tient alors lieu d'import.
"""
import re
from dataclasses import dataclass

PYTHON, JAVASCRIPT, GO, RUST, JAVA, C, PHP, RUBY, CSHARP, VB, FSHARP, SWIFT = (
    "python", "javascript", "go", "rust", "java", "c", "php", "ruby", "csharp", "vb", "fsharp", "swift")
DOTNET = (CSHARP, VB, FSHARP)      # les mêmes espaces de noms, rangés sous CSHARP dans le catalogue


@dataclass(frozen=True)
class Bibliotheque:
    cle: str
    nom: str
    purl: str           # sans version : la version se lit dans les dépendances déclarées ; vide pour une bibliothèque standard
    modules: tuple      # (langage, préfixe de module) : « crypto/ » couvre crypto/tls, « nacl » couvre nacl.public
    sans_import: tuple = ()     # (langage, motif) : ce que le code nomme sans import (groupe « nom »)


def _modules(langage, *prefixes):
    return tuple((langage, p) for p in prefixes)


def _fonction(debut):
    """L'appel d'une fonction globale de PHP dont le nom commence ainsi : ni méthode, ni déclaration."""
    return re.compile(rf"(?<![\w$>:\\])(?<!function )(?P<nom>\\?{debut}\w*)\s*\(")


def _constante(nom):
    """Une constante Ruby de premier niveau : « OpenSSL:: », pas « Mon::OpenSSL:: »."""
    return re.compile(rf"(?<![\w.:$@])(?:::)?(?P<nom>{nom})::")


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
    Bibliotheque("rust-rsa", "rsa (RustCrypto)", "pkg:cargo/rsa", _modules(RUST, "rsa")),
    Bibliotheque("rust-dsa", "dsa (RustCrypto)", "pkg:cargo/dsa", _modules(RUST, "dsa")),
    Bibliotheque("rust-ecdsa", "ecdsa (RustCrypto)", "pkg:cargo/ecdsa", _modules(RUST, "ecdsa")),
    Bibliotheque("rust-p256", "p256 (RustCrypto)", "pkg:cargo/p256", _modules(RUST, "p256")),
    Bibliotheque("rust-p384", "p384 (RustCrypto)", "pkg:cargo/p384", _modules(RUST, "p384")),
    Bibliotheque("rust-p521", "p521 (RustCrypto)", "pkg:cargo/p521", _modules(RUST, "p521")),
    Bibliotheque("rust-k256", "k256 (RustCrypto)", "pkg:cargo/k256", _modules(RUST, "k256")),
    Bibliotheque("rust-ml-kem", "ml-kem (RustCrypto)", "pkg:cargo/ml-kem", _modules(RUST, "ml_kem")),
    Bibliotheque("rust-ml-dsa", "ml-dsa (RustCrypto)", "pkg:cargo/ml-dsa", _modules(RUST, "ml_dsa")),
    Bibliotheque("rust-slh-dsa", "slh-dsa (RustCrypto)", "pkg:cargo/slh-dsa", _modules(RUST, "slh_dsa")),
    Bibliotheque("libcrux-ml-kem", "libcrux-ml-kem", "pkg:cargo/libcrux-ml-kem", _modules(RUST, "libcrux_ml_kem")),
    Bibliotheque("libcrux-ml-dsa", "libcrux-ml-dsa", "pkg:cargo/libcrux-ml-dsa", _modules(RUST, "libcrux_ml_dsa")),
    Bibliotheque("ed25519-dalek", "ed25519-dalek", "pkg:cargo/ed25519-dalek", _modules(RUST, "ed25519_dalek")),
    Bibliotheque("x25519-dalek", "x25519-dalek", "pkg:cargo/x25519-dalek", _modules(RUST, "x25519_dalek")),
    Bibliotheque("curve25519-dalek", "curve25519-dalek", "pkg:cargo/curve25519-dalek",
                 _modules(RUST, "curve25519_dalek")),
    Bibliotheque("rust-boring", "boring (BoringSSL, Rust)", "pkg:cargo/boring", _modules(RUST, "boring")),
    Bibliotheque("rust-native-tls", "native-tls", "pkg:cargo/native-tls", _modules(RUST, "native_tls")),
    Bibliotheque("rust-jsonwebtoken", "jsonwebtoken (Rust)", "pkg:cargo/jsonwebtoken",
                 _modules(RUST, "jsonwebtoken")),
    Bibliotheque("rust-josekit", "josekit", "pkg:cargo/josekit", _modules(RUST, "josekit")),
    Bibliotheque("rust-snow", "snow (protocole Noise)", "pkg:cargo/snow", _modules(RUST, "snow")),
    Bibliotheque("rust-hpke", "hpke (Rust)", "pkg:cargo/hpke", _modules(RUST, "hpke")),
    Bibliotheque("dotnet-crypto", "Cryptographie de .NET (bibliothèque standard)", "",
                 _modules(CSHARP, "System.Security.Cryptography", "System.Net.Security")),
    Bibliotheque("dotnet-identitymodel", "Microsoft IdentityModel (jetons JWT)", "",
                 _modules(CSHARP, "Microsoft.IdentityModel.Tokens", "Microsoft.IdentityModel.JsonWebTokens",
                          "System.IdentityModel.Tokens.Jwt")),
    Bibliotheque("bouncy-castle-dotnet", "Bouncy Castle (.NET)", "", _modules(CSHARP, "Org.BouncyCastle")),
    Bibliotheque("nsec", "NSec (libsodium)", "pkg:nuget/NSec.Cryptography", _modules(CSHARP, "NSec.Cryptography")),
    Bibliotheque("sodium-core", "Sodium.Core (libsodium)", "pkg:nuget/Sodium.Core", _modules(CSHARP, "Sodium")),
    Bibliotheque("jose-jwt", "jose-jwt (.NET)", "pkg:nuget/jose-jwt", _modules(CSHARP, "Jose")),
    Bibliotheque("java-jca", "Java JCA et JSSE (bibliothèque standard)", "",
                 _modules(JAVA, "javax.crypto", "java.security", "javax.net.ssl")),
    Bibliotheque("bouncy-castle", "Bouncy Castle", "", _modules(JAVA, "org.bouncycastle")),
    Bibliotheque("openssl", "OpenSSL (ou une bibliothèque compatible : BoringSSL, LibreSSL)", "",
                 _modules(C, "openssl/") + _modules(SWIFT, "OpenSSL")),
    Bibliotheque("libsodium", "libsodium", "", _modules(C, "sodium.h", "sodium/")),
    Bibliotheque("mbedtls", "Mbed TLS", "", _modules(C, "mbedtls/", "psa/crypto.h")),
    Bibliotheque("botan", "Botan", "", _modules(C, "botan/")),
    Bibliotheque("wolfssl", "wolfSSL", "", _modules(C, "wolfssl/")),
    Bibliotheque("gnutls", "GnuTLS", "", _modules(C, "gnutls/")),
    Bibliotheque("liboqs", "liboqs (Open Quantum Safe)", "", _modules(C, "oqs/")),
    Bibliotheque("apple-crypto", "Cryptographie d'Apple (CryptoKit, CommonCrypto, Security)", "",
                 _modules(SWIFT, "CryptoKit", "CommonCrypto", "Security")),
    Bibliotheque("swift-crypto", "Swift Crypto", "pkg:swift/github.com/apple/swift-crypto",
                 _modules(SWIFT, "Crypto", "CryptoExtras", "_CryptoExtras")),
    Bibliotheque("swift-certificates", "Swift Certificates (X.509)", "pkg:swift/github.com/apple/swift-certificates",
                 _modules(SWIFT, "X509")),
    Bibliotheque("swift-nio-ssl", "SwiftNIO SSL (BoringSSL)", "pkg:swift/github.com/apple/swift-nio-ssl",
                 _modules(SWIFT, "NIOSSL")),
    Bibliotheque("cryptoswift", "CryptoSwift", "pkg:swift/github.com/krzyzanowskim/CryptoSwift",
                 _modules(SWIFT, "CryptoSwift")),
    Bibliotheque("swift-sodium", "Swift-Sodium (libsodium)", "pkg:swift/github.com/jedisct1/swift-sodium",
                 _modules(SWIFT, "Sodium", "Clibsodium")),
    Bibliotheque("jwt-kit", "JWTKit", "pkg:swift/github.com/vapor/jwt-kit", _modules(SWIFT, "JWTKit")),
    Bibliotheque("phpseclib", "phpseclib", "pkg:composer/phpseclib/phpseclib", _modules(PHP, "phpseclib3", "phpseclib")),
    Bibliotheque("halite", "Halite (Paragon IE)", "pkg:composer/paragonie/halite", _modules(PHP, "ParagonIE\\Halite")),
    Bibliotheque("defuse-php-encryption", "defuse/php-encryption", "pkg:composer/defuse/php-encryption",
                 _modules(PHP, "Defuse\\Crypto")),
    Bibliotheque("php-openssl", "Extension openssl de PHP", "", (), ((PHP, _fonction(
        "openssl_(?:cipher|cms|csr|decrypt|dh|digest|encrypt|error|free|get|open|pbkdf2|pkcs|pkey|private|public"
        "|random|seal|sign|spki|verify|x509)")),)),
    Bibliotheque("php-sodium", "Extension sodium de PHP (libsodium)", "", (),
                 ((PHP, _fonction("sodium_crypto_")),)),
    Bibliotheque("php-jwt", "firebase/php-jwt", "pkg:composer/firebase/php-jwt", _modules(PHP, "Firebase\\JWT")),
    Bibliotheque("lcobucci-jwt", "lcobucci/jwt", "pkg:composer/lcobucci/jwt", _modules(PHP, "Lcobucci\\JWT")),
    Bibliotheque("web-token", "JWT Framework (web-token)", "", _modules(PHP, "Jose\\Component")),
    Bibliotheque("ruby-openssl", "openssl (Ruby)", "", _modules(RUBY, "openssl"), ((RUBY, _constante("OpenSSL")),)),
    Bibliotheque("rbnacl", "RbNaCl (libsodium)", "pkg:gem/rbnacl", _modules(RUBY, "rbnacl"),
                 ((RUBY, _constante("RbNaCl")),)),
    Bibliotheque("ruby-jwt", "jwt (Ruby)", "pkg:gem/jwt", _modules(RUBY, "jwt"),
                 ((RUBY, re.compile(r"(?<![\w.:$@])(?:::)?(?P<nom>JWT)\.(?:encode|decode)\b")),)),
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
    ".cs": CSHARP,
    ".vb": VB,
    **dict.fromkeys((".fs", ".fsx", ".fsi"), FSHARP),
    ".swift": SWIFT,
}

# Chaque motif capture le mot-clé (groupe « cle ») et le module (groupe « module ») ;
# le contexte se lit à la position du mot-clé, pas du module, souvent écrit entre guillemets.
_SEPARATEUR = {PYTHON: ".", JAVASCRIPT: "/", GO: "/", RUST: "::", JAVA: ".", C: "/", PHP: "\\", RUBY: "/",
               CSHARP: ".", SWIFT: "."}
MOTIFS = {
    PYTHON: (re.compile(r"^\s*(?P<cle>import)\s+(?P<module>[\w.]+(?:\s*,\s*[\w.]+)*)"),
             re.compile(r"^\s*(?P<cle>from)\s+(?P<module>[\w.]+)\s+import\b")),
    JAVASCRIPT: (re.compile(r"(?<![\w$.])(?P<cle>from)\s*['\"](?P<module>[^'\"]+)['\"]"),
                 re.compile(r"(?<![\w$.])(?P<cle>import)\s*(?:\(\s*)?['\"](?P<module>[^'\"]+)['\"]"),
                 re.compile(r"(?<![\w$.])(?P<cle>require)\s*\(\s*['\"](?P<module>[^'\"]+)['\"]\s*\)")),
    GO: (re.compile(r"^\s*(?P<cle>import)\s+(?:[\w.]+\s+)?\"(?P<module>[^\"]+)\""),),
    RUST: (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?P<cle>use)\s+(?:::)?(?P<module>\w+)"),
           re.compile(r"^\s*(?P<cle>extern\s+crate)\s+(?P<module>\w+)")),
    JAVA: (re.compile(r"^\s*(?P<cle>import)\s+(?:static\s+)?(?P<module>[\w.]+)"),),
    C: (re.compile(r"^\s*(?P<cle>#\s*(?:include|import))\s*[<\"](?P<module>[^>\"]+)[>\"]"),),
    PHP: (re.compile(r"^\s*(?P<cle>use)\s+(?:function\s+|const\s+)?\\?(?P<module>[\w\\]+)"),),
    RUBY: (re.compile(r"^\s*(?P<cle>require)\s*\(?\s*['\"](?P<module>[^'\"]+)['\"]"),),
    # « using (…) » et « using var x = » ouvrent une ressource : ce ne sont pas des imports.
    CSHARP: (re.compile(r"^\s*(?:global\s+)?(?P<cle>using)\s+(?:static\s+|\w+\s*=\s*)?(?:global::)?(?P<module>[\w.]+)\s*;"),),
    VB: (re.compile(r"^\s*(?P<cle>Imports)\s+(?P<module>(?:\w+\s*=\s*)?[\w.]+(?:\s*,\s*(?:\w+\s*=\s*)?[\w.]+)*)",
                    re.IGNORECASE),),
    FSHARP: (re.compile(r"^\s*(?P<cle>open)\s+(?:type\s+)?(?:global\.)?(?P<module>[\w.]+)"),),
    # « @testable import X », « public import X », « import struct X.Y ».
    SWIFT: (re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|package|internal|fileprivate|private)\s+)?"
                       r"(?P<cle>import)\s+(?:(?:struct|class|enum|protocol|typealias|func|let|var)\s+)?(?P<module>\w[\w.]*)"),),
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
    langage = CSHARP if langage in DOTNET else langage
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
    # `mod hpke; use hpke::X;` prend le module du fichier, pas le paquet.
    du_fichier = noms_rust_du_fichier("\n".join(lignes)) if langage == RUST else ()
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
                modules = m["module"].split(",") if langage in (PYTHON, VB) else [m["module"]]
                for module in modules:
                    if langage == VB:       # « Imports Alias = Global.Espace »
                        module = re.sub(r"^\s*(?:\w+\s*=\s*)?(?:Global\.)?", "", module, flags=re.IGNORECASE)
                    cle = bibliotheque(langage, module.strip())
                    if cle and module not in du_fichier:
                        trouves.append((cle, numero, (numero, m.start("cle"))))
    return trouves


# Rust : un chemin complet (« rsa::pkcs8:: ») nomme le paquet, sauf si le fichier donne ce nom à autre chose.
_CHEMIN_RUST = re.compile(r"(?<![\w:$])(?:::)?(?P<nom>" + "|".join(
    sorted(p for b in CATALOGUE for langue, p in b.modules if langue == RUST)) + r")::")
# Le retrait reste sur sa ligne (« [^\S\n]* ») : des milliers de lignes vides se lisent une seule fois.
_MODULE_RUST = re.compile(r"^[^\S\n]*(?:pub(?:\([^)\n]*\))?\s+)?mod\s+(\w+)", re.MULTILINE)
_USE_RUST = re.compile(r"^[^\S\n]*(?:pub(?:\([^)\n]*\))?\s+)?use\s+([^;]+);", re.MULTILINE)
_LIE_RUST = re.compile(r"(\w+)(?:\s*::\s*\{\s*self\b|\s+as\s+(\w+)|(?!\s*::|\w))")


def noms_rust_du_fichier(texte):
    """Les noms qu'un fichier Rust lie lui-même : ses modules, et ce que ses « use » prennent
    dans un autre paquet. Après `use openssl::rsa;`, « rsa:: » n'est pas le paquet rsa."""
    noms = set(_MODULE_RUST.findall(texte))
    # Après le dernier « ; », aucun « use » ne se termine : inutile de le chercher jusqu'au bout du fichier.
    for m in _USE_RUST.finditer(texte[:texte.rfind(";") + 1]):
        racine = re.match(r"\W*(\w*)", m[1])[1]       # `use rsa::{self, …}` garde rsa au paquet
        noms.update({lie[2] or lie[1] for lie in _LIE_RUST.finditer(m[1])} - {racine})
    return noms


def sans_import(lignes, extension):
    """Les bibliothèques que le code nomme sans import : [(clé, ligne, colonne, nom)].

    Le nom est celui qu'un appel emploie ; le contexte se lit à la colonne."""
    langage = LANGAGES.get(extension)
    motifs = [(b.cle, motif) for b in CATALOGUE for langue, motif in b.sans_import if langue == langage]
    if langage == RUST:
        du_fichier = None
        trouves = []
        for numero, ligne in enumerate(lignes, 1):
            for m in _CHEMIN_RUST.finditer(ligne):
                if du_fichier is None:
                    du_fichier = noms_rust_du_fichier("\n".join(lignes))
                if m["nom"] not in du_fichier:
                    trouves.append((bibliotheque(RUST, m["nom"]), numero, m.start("nom"), m["nom"]))
        return trouves
    return [(cle, numero, m.start("nom"), m["nom"]) for numero, ligne in enumerate(lignes, 1)
            for cle, motif in motifs for m in motif.finditer(ligne)]
