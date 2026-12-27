"""Le rattachement d'un algorithme à la bibliothèque qui le fournit.

Un import lie des noms : `from cryptography.hazmat.primitives.asymmetric import rsa`
lie `rsa` à cryptography, `import "crypto/mlkem"` lie `mlkem` à la bibliothèque
standard de Go. Quand un algorithme est nommé sur une ligne qui appelle l'un de
ces noms (`rsa.generate_private_key(`, `mlkem.GenerateKey768(`,
`Cipher.getInstance("AES/GCM/NoPadding")`), il est rattaché à sa bibliothèque.

La lecture est syntaxique et locale : un nom lié par un import, suivi de « . »,
« :: », « \\ » ou « ( », hors chaîne et hors commentaire, sur la ligne même de
l'algorithme. Un appel indirect (variable, fonction intermédiaire, autre
fichier) n'est pas suivi. En C et C++, un #include ne lie aucun nom : rien
n'est rattaché.
"""
import re

from . import imports

# Le nom qu'un module lie quand l'import n'en donne pas : Ruby nomme ses modules à part.
NOMS_RUBY = {"openssl": ("OpenSSL",), "rbnacl": ("RbNaCl",), "jwt": ("JWT",)}
# « using System.Security.Cryptography; » rend visibles tous ses types, sans les nommer : ceux des algorithmes
# du catalogue.
TYPES_DOTNET = ("RSA", "RSACng", "RSAOpenSsl", "RSACryptoServiceProvider", "ECDsa", "ECDsaCng", "ECDsaOpenSsl",
                "ECDiffieHellman", "ECDiffieHellmanCng", "ECDiffieHellmanOpenSsl", "DSA", "DSACng",
                "DSACryptoServiceProvider", "MLKem", "MLDsa", "SlhDsa", "MD5", "MD5CryptoServiceProvider", "SHA1",
                "SHA1Managed", "SHA1CryptoServiceProvider", "TripleDES", "TripleDESCryptoServiceProvider", "DES",
                "DESCryptoServiceProvider")

# De même pour « import CryptoKit » en Swift, et pour Swift Crypto qui reprend ses noms.
TYPES_SWIFT = ("P256", "P384", "P521", "Curve25519", "MLKEM768", "MLKEM1024", "MLDSA65", "MLDSA87",
               "XWingMLKEM768X25519", "Insecure", "_RSA")
MODULES_SWIFT = ("CryptoKit", "Crypto", "CryptoExtras", "_CryptoExtras")

_PY_IMPORT = re.compile(r"^\s*import\s+(?P<liste>[\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)")
_PY_FROM = re.compile(r"^\s*from\s+(?P<module>[\w.]+)\s+import\s+\(?(?P<liste>[\w\s,]+)")
_GO_SEUL = re.compile(r"^\s*import\s+(?:(?P<alias>[\w.]+)\s+)?\"(?P<module>[^\"]+)\"")
_GO_BLOC = re.compile(r"^\s*(?:(?P<alias>[\w.]+)\s+)?\"(?P<module>[^\"]+)\"")
_JS_REQUIRE = re.compile(r"(?:const|let|var)\s+(?:(?P<nom>[\w$]+)|\{(?P<liste>[^{}]*)\})\s*=\s*require\(\s*['\"](?P<module>[^'\"]+)['\"]")
_JS_IMPORT = re.compile(r"\bimport\s+(?:(?P<defaut>[\w$]+)\s*,?\s*)?(?:\*\s*as\s+(?P<espace>[\w$]+))?\s*"
                        r"(?:\{(?P<liste>[^{}]*)\})?\s*from\s*['\"](?P<module>[^'\"]+)['\"]")
_BLANCS = re.compile(r"\s{2,}")     # une suite d'espaces se partagerait entre plusieurs « \s* », à chaque fois autrement
_RUST_USE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:::)?(?P<racine>\w+)(?:::(?P<reste>[^;]+))?;")
_JAVA = re.compile(r"^\s*import\s+(?:static\s+)?(?P<module>[\w.]+?)(?P<tout>\.\*)?\s*;")
_PHP = re.compile(r"^\s*use\s+(?:function\s+|const\s+)?\\?(?P<module>[\w\\]+)(?:\s+as\s+(?P<alias>\w+))?")
_RUBY = re.compile(r"^\s*require\s*\(?\s*['\"](?P<module>[^'\"]+)['\"]")


def _alias(element):
    """« nom as alias » → alias ; « nom » → nom."""
    mots = element.split()
    return mots[-1] if len(mots) == 3 else (mots[0] if mots else "")


def _lier(noms, cle, *liste):
    for nom in liste:
        if nom and nom != "*":
            noms[nom] = cle


def noms_lies(lignes, extension):
    """{nom lié : clé de la bibliothèque} pour les imports du catalogue d'un fichier."""
    langage = imports.LANGAGES.get(extension)
    noms = {}
    bloc_go = False
    for ligne in lignes:
        if langage == imports.PYTHON:
            m = _PY_IMPORT.match(ligne)
            if m:
                for element in m["liste"].split(","):
                    module = element.split()[0]
                    cle = imports.bibliotheque(imports.PYTHON, module)
                    if cle:
                        mots = element.split()
                        _lier(noms, cle, mots[2] if len(mots) == 3 else module.split(".")[0])
            m = _PY_FROM.match(ligne)
            cle = m and imports.bibliotheque(imports.PYTHON, m["module"])
            if cle:
                _lier(noms, cle, *(_alias(e) for e in m["liste"].split(",")))
        elif langage == imports.GO:
            if bloc_go:
                bloc_go = not ligne.strip().startswith(")")
                m = _GO_BLOC.match(ligne)
            else:
                bloc_go = bool(imports.BLOC_GO.match(ligne))
                m = _GO_SEUL.match(ligne)
            cle = m and imports.bibliotheque(imports.GO, m["module"])
            if cle:
                _lier(noms, cle, m["alias"] or m["module"].rsplit("/", 1)[-1])
        elif langage == imports.JAVASCRIPT:
            ligne = _BLANCS.sub(" ", ligne)
            for motif in (_JS_REQUIRE, _JS_IMPORT):
                for m in motif.finditer(ligne):
                    cle = imports.bibliotheque(imports.JAVASCRIPT, m["module"])
                    if not cle:
                        continue
                    liste = [_alias(e.replace(":", " as ")) for e in (m["liste"] or "").split(",")]
                    _lier(noms, cle, *(m.groupdict().get(k) for k in ("nom", "defaut", "espace")), *liste)
        elif langage == imports.RUST:
            m = _RUST_USE.match(ligne)
            cle = m and imports.bibliotheque(imports.RUST, m["racine"])
            if cle:
                _lier(noms, cle, m["racine"])
                reste = (m["reste"] or "").strip()
                elements = reste.strip("{}").split(",") if reste.startswith("{") else [reste]
                _lier(noms, cle, *(_alias(e.strip().rsplit("::", 1)[-1]) for e in elements if e.strip()))
        elif langage == imports.JAVA:
            m = _JAVA.match(ligne)
            cle = m and imports.bibliotheque(imports.JAVA, m["module"])
            if cle and not m["tout"]:
                _lier(noms, cle, m["module"].rsplit(".", 1)[-1])
        elif langage == imports.PHP:
            m = _PHP.match(ligne)
            cle = m and imports.bibliotheque(imports.PHP, m["module"])
            if cle:
                _lier(noms, cle, m["alias"] or m["module"].rsplit("\\", 1)[-1])
        elif langage == imports.RUBY:
            m = _RUBY.match(ligne)
            cle = m and imports.bibliotheque(imports.RUBY, m["module"])
            if cle:
                _lier(noms, cle, *NOMS_RUBY.get(m["module"], ()))
        elif langage in imports.DOTNET:
            m = imports.MOTIFS[langage][0].match(ligne)
            if m and "System.Security.Cryptography" in re.split(r"\s*,\s*", m["module"]):
                _lier(noms, "dotnet-crypto", *TYPES_DOTNET)
        elif langage == imports.SWIFT:
            m = imports.MOTIFS[imports.SWIFT][0].match(ligne)
            if m and m["module"] in MODULES_SWIFT:
                _lier(noms, imports.bibliotheque(imports.SWIFT, m["module"]), *TYPES_SWIFT)
    return noms


def motif(noms):
    """Un appel d'un nom lié : le nom, suivi de « . », « :: », « \\ » ou « ( »."""
    if not noms:
        return None
    alternatives = "|".join(re.escape(n) for n in sorted(noms))
    return re.compile(rf"(?<![\w$.\\])(?P<nom>{alternatives})\s*(?:\.|::|\\|\()")


def dans_la_ligne(ligne, motif_compile, noms, est_du_code):
    """Les bibliothèques appelées sur la ligne, là où le masque dit « code »."""
    if motif_compile is None:
        return set()
    return {noms[m["nom"]] for m in motif_compile.finditer(ligne) if est_du_code(m.start("nom"))}
