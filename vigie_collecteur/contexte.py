"""Le contexte d'une occurrence : code, chaîne, commentaire, configuration, test.

Un nom d'algorithme dans un commentaire ne pèse pas comme un appel : chaque
occurrence dit où elle se trouve. L'analyse est lexicale, langage par langage
(commentaires et chaînes), sans compilation ni exécution. Elle ne dit pas que
le code est appelé : « code » veut dire « hors commentaire et hors chaîne ».

Un fichier de test (dossier ou nom de test) donne le contexte « test » à toutes
ses occurrences. Une chaîne d'un fichier de traduction donne « traduction » : un
texte affiché, pas un usage. « sha1 » ou « md5 » qui nomme une donnée
(`fichier.sha1`, `sha1: …`) donne « nom » : une colonne ou un champ, pas un calcul.
"""
import functools
import itertools
import re
from dataclasses import dataclass

CODE, CHAINE, COMMENTAIRE, CONFIGURATION, TEST = "code", "chaine", "commentaire", "configuration", "test"
NOM, TRADUCTION = "nom", "traduction"
# Quand un même algorithme apparaît plusieurs fois sur une ligne, le contexte le
# plus fort l'emporte.
FORCE = {CODE: 5, CONFIGURATION: 5, CHAINE: 4, NOM: 3, TRADUCTION: 2, COMMENTAIRE: 1}


@dataclass(frozen=True)
class Syntaxe:
    lignes: tuple = ()          # débuts de commentaire jusqu'à la fin de la ligne
    blocs: tuple = ()           # (début, fin) des commentaires de bloc
    chaines: tuple = ()         # délimiteurs d'une ligne
    longues: tuple = ()         # délimiteurs qui peuvent couvrir plusieurs lignes
    hors_chaine: str = CODE     # le contexte de ce qui n'est ni chaîne ni commentaire
    echappement: bool = True    # « \ » protège le caractère suivant d'une chaîne
    neutres: tuple = ()         # ce qui ressemble à un début de commentaire sans en être un


C_ = Syntaxe(("//",), (("/*", "*/"),), ('"', "'"))
SYNTAXES = {
    ".py": Syntaxe(("#",), (), ('"', "'"), ('"""', "'''")),
    ".go": Syntaxe(("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    ".rs": Syntaxe(("//",), (("/*", "*/"),), ('"',)),          # « ' » ouvre aussi une durée de vie
    ".js": Syntaxe(("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    ".swift": Syntaxe(("//",), (("/*", "*/"),), ('"',), ('"""',)),
    ".vb": Syntaxe(("'",), (), ('"',), echappement=False),
    # « ' » marque aussi un type générique ; « (*) » est l'opérateur de multiplication.
    ".fs": Syntaxe(("//",), (("(*", "*)"),), ('"',), ('"""',), neutres=("(*)",)),
    ".kt": Syntaxe(("//",), (("/*", "*/"),), ('"', "'"), ('"""',)),
    ".php": Syntaxe(("//", "#"), (("/*", "*/"),), ('"', "'")),
    ".rb": Syntaxe(("#",), (("=begin", "=end"),), ('"', "'")),
    ".ex": Syntaxe(("#",), (), ('"', "'"), ('"""',)),
    ".erl": Syntaxe(("%",), (), ('"',)),
    ".conf": Syntaxe(("#",), hors_chaine=CONFIGURATION),
    ".cnf": Syntaxe(("#", ";"), hors_chaine=CONFIGURATION),
    ".properties": Syntaxe(("#", "!"), hors_chaine=CONFIGURATION),
}
for _ext in (".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
    SYNTAXES[_ext] = SYNTAXES[".js"]
for _ext in (".kts", ".scala", ".groovy"):
    SYNTAXES[_ext] = SYNTAXES[".kt"]
SYNTAXES[".exs"] = SYNTAXES[".ex"]
SYNTAXES[".fsx"] = SYNTAXES[".fsi"] = SYNTAXES[".fs"]
for _ext in (".java", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".m", ".mm", ".dart"):
    SYNTAXES[_ext] = C_

DOSSIERS_DE_TEST = frozenset({"test", "tests", "__tests__", "spec", "specs", "testdata", "testing", "e2e"})
NOM_DE_TEST = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rb|exs?)|.+_spec\.rb"
    r"|.+(?:Test|Tests|IT)\.(?:java|kt|scala|groovy|php|cs|vb|fs|swift)"
    r"|.+\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs))$")


def est_un_test(chemin):
    *dossiers, nom = chemin.split("/")
    return any(d.lower() in DOSSIERS_DE_TEST for d in dossiers) or bool(NOM_DE_TEST.match(nom))


DOSSIERS_DE_TRADUCTION = frozenset({"l10n", "i18n", "locale", "locales", "lang", "langs", "languages", "translations"})
LANGUE = re.compile(r"^[a-z]{2,3}(?:[-_@][A-Za-z0-9]{2,8})*$")      # fr, pt_BR, zh-Hans-CN, sr@latin
TEXTES_JAVA = re.compile(r"^messages(?:_[A-Za-z0-9_]+)?\.properties$")


def est_une_traduction(chemin):
    """Un fichier de textes traduits : `l10n/fr.js`, `lang/pt_BR/auth.php`, `messages_fr.properties`.

    Le code d'un module « i18n » n'en est pas un : après le dossier, il faut un code de langue."""
    *dossiers, nom = chemin.split("/")
    if TEXTES_JAVA.match(nom):
        return True
    suite = [*dossiers, nom.split(".", 1)[0]]
    return any(d.lower() in DOSSIERS_DE_TRADUCTION and LANGUE.match(suivant)
               for d, suivant in itertools.pairwise(suite))


# Des noms de données courants : l'empreinte d'un fichier s'appelle souvent « sha1 » ou « md5 ».
_NOM_DE_DONNEE = re.compile(r"(?:sha1|sha_1|md5)\b(?P<suite>\s*.{0,2})")
_RECEVEUR = re.compile(r"(?P<receveur>[\w$\])]+)(?:\??\.|->)$")
_RECEVEURS_CRYPTO = re.compile(r"^(?:\w*(?:hash|hashes|hashlib|digest|digests|crypto|algo|algos|algorithm|algorithms)|md)$",
                               re.IGNORECASE)
_LIGNE_DE_CALCUL = re.compile(r"digest|hash|hmac|openssl", re.IGNORECASE)
RECUL_MAX = 200     # ce qu'on relit avant un nom : une ligne de code minifié peut porter des milliers de noms


@functools.lru_cache(maxsize=1)
def _est_une_ligne_de_calcul(ligne):
    return bool(_LIGNE_DE_CALCUL.search(ligne))


def est_un_nom_de_donnee(ligne, position, extension):
    """« sha1 » ou « md5 », en minuscules, qui nomme une donnée : `x.sha1`, `sha1: …`, `:sha1` en Ruby.

    Un appel, une valeur ou un attribut d'un module de hachage (`hashlib.sha1`) n'en est pas un."""
    m = _NOM_DE_DONNEE.match(ligne, position)
    if not m:
        return False
    suite, avant = m["suite"], ligne[max(0, position - RECUL_MAX):position]
    if suite.startswith(":") and not suite.startswith("::") and not avant.endswith((":", ".")):
        return True         # une clé : « sha1: valeur »
    if extension == ".rb" and re.search(r"(?<!:):$", avant):
        return not _est_une_ligne_de_calcul(ligne)       # « t.string :sha1 », pas « digest(:sha1) »
    receveur = _RECEVEUR.search(avant)
    return bool(receveur and not suite.lstrip().startswith(("(", ".", ":"))
                and receveur["receveur"][0] not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                and not _RECEVEURS_CRYPTO.match(receveur["receveur"]))


@functools.cache
def _jetons(extension):
    """Ce qui fait changer d'état hors chaîne et hors commentaire : (motif, {jeton : (genre, fin)})."""
    syntaxe = SYNTAXES.get(extension, Syntaxe())
    genres = {}
    for jeton, genre, fin in ([(t, "l", "") for t in syntaxe.lignes] + [(t, "c", "") for t in syntaxe.neutres]
                              + [(d, "s", d) for d in syntaxe.longues + syntaxe.chaines]
                              + [(debut, "m", fin) for debut, fin in syntaxe.blocs]):
        genres[jeton] = (genre, fin)
    # Le plus long d'abord : « """ » avant « " », « (*) » avant « (* ».
    return re.compile("|".join(map(re.escape, sorted(genres, key=len, reverse=True))) or r"(?!)"), genres


def _fin_de_chaine(texte, debut, fin, longue, echappement):
    """La position qui suit une chaîne ouverte juste avant `debut` ; sa ligne la borne si elle n'est pas longue."""
    i, n = debut, len(texte)
    while i < n:
        if echappement and texte[i] == "\\" and i + 1 < n and texte[i + 1] != "\n":
            i += 2
        elif texte.startswith(fin, i):
            return i + len(fin)
        elif texte[i] == "\n" and not longue:
            return i
        else:
            i += 1
    return n


def masques(texte, extension):
    """Pour chaque ligne, une chaîne de même longueur : « c » hors chaîne et hors
    commentaire, « s » dans une chaîne, « m » dans un commentaire."""
    syntaxe = SYNTAXES.get(extension, Syntaxe())
    motif, genres = _jetons(extension)
    morceaux, i, n = [], 0, len(texte)
    while i < n:
        m = motif.search(texte, i)
        if m is None:
            break
        morceaux.append("c" * (m.start() - i))
        genre, fin = genres[m[0]]
        if genre == "c":
            suite = m.end()
        elif genre == "s":
            suite = _fin_de_chaine(texte, m.end(), fin, fin in syntaxe.longues, syntaxe.echappement)
        else:
            trouvee = texte.find(fin or "\n", m.end())
            suite = n if trouvee < 0 else trouvee + len(fin)
        morceaux.append(("m" if genre == "l" else genre) * (suite - m.start()))
        i = suite
    morceaux.append("c" * (n - i))
    masque = "".join(morceaux)
    # Le même découpage en lignes que le texte.
    sortie, debut = [], 0
    for ligne in texte.split("\n"):
        sortie.append(masque[debut:debut + len(ligne)])
        debut += len(ligne) + 1
    return sortie


def selon_masque(masque, position, syntaxe_hors_chaine=CODE):
    genre = masque[position] if position < len(masque) else "c"
    return {"c": syntaxe_hors_chaine, "s": CHAINE, "m": COMMENTAIRE}[genre]


def hors_chaine(extension):
    return SYNTAXES.get(extension, Syntaxe()).hors_chaine
