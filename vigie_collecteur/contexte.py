"""Le contexte d'une occurrence : code, chaîne, commentaire, configuration, test.

Un nom d'algorithme dans un commentaire ne pèse pas comme un appel : chaque
occurrence dit où elle se trouve. L'analyse est lexicale, langage par langage
(commentaires et chaînes), sans compilation ni exécution. Elle ne dit pas que
le code est appelé : « code » veut dire « hors commentaire et hors chaîne ».

Un fichier de test (dossier ou nom de test) donne le contexte « test » à toutes
ses occurrences.
"""
import re
from dataclasses import dataclass

CODE, CHAINE, COMMENTAIRE, CONFIGURATION, TEST = "code", "chaine", "commentaire", "configuration", "test"
# Quand un même algorithme apparaît plusieurs fois sur une ligne, le contexte le
# plus fort l'emporte.
FORCE = {CODE: 3, CONFIGURATION: 3, CHAINE: 2, COMMENTAIRE: 1}


@dataclass(frozen=True)
class Syntaxe:
    lignes: tuple = ()          # débuts de commentaire jusqu'à la fin de la ligne
    blocs: tuple = ()           # (début, fin) des commentaires de bloc
    chaines: tuple = ()         # délimiteurs d'une ligne, avec échappement par « \ »
    longues: tuple = ()         # délimiteurs qui peuvent couvrir plusieurs lignes
    hors_chaine: str = CODE     # le contexte de ce qui n'est ni chaîne ni commentaire


C_ = Syntaxe(("//",), (("/*", "*/"),), ('"', "'"))
SYNTAXES = {
    ".py": Syntaxe(("#",), (), ('"', "'"), ('"""', "'''")),
    ".go": Syntaxe(("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    ".rs": Syntaxe(("//",), (("/*", "*/"),), ('"',)),          # « ' » ouvre aussi une durée de vie
    ".js": Syntaxe(("//",), (("/*", "*/"),), ('"', "'"), ("`",)),
    ".swift": Syntaxe(("//",), (("/*", "*/"),), ('"',), ('"""',)),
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
for _ext in (".java", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".m", ".mm", ".dart"):
    SYNTAXES[_ext] = C_

DOSSIERS_DE_TEST = frozenset({"test", "tests", "__tests__", "spec", "specs", "testdata", "testing", "e2e"})
NOM_DE_TEST = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rb|exs?)|.+_spec\.rb"
    r"|.+(?:Test|Tests|IT)\.(?:java|kt|scala|groovy|php|cs|swift)"
    r"|.+\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs))$")


def est_un_test(chemin):
    *dossiers, nom = chemin.split("/")
    return any(d.lower() in DOSSIERS_DE_TEST for d in dossiers) or bool(NOM_DE_TEST.match(nom))


def masques(texte, extension):
    """Pour chaque ligne, une chaîne de même longueur : « c » hors chaîne et hors
    commentaire, « s » dans une chaîne, « m » dans un commentaire."""
    syntaxe = SYNTAXES.get(extension, Syntaxe())
    sortie, ligne = [], []
    etat, fin = "c", ""
    i, n = 0, len(texte)
    ouvrants = sorted([(d, "s", d) for d in syntaxe.longues + syntaxe.chaines]
                      + [(debut, "b", f) for debut, f in syntaxe.blocs], key=lambda o: -len(o[0]))
    while i < n:
        car = texte[i]
        if car == "\n":
            sortie.append("".join(ligne))
            ligne = []
            if etat == "s" and fin not in syntaxe.longues:
                etat = "c"      # une chaîne d'une ligne non fermée s'arrête là
            elif etat == "l":
                etat = "c"
            i += 1
            continue
        if etat == "c":
            if any(texte.startswith(t, i) for t in syntaxe.lignes):
                etat = "l"
                ligne.append("m")
                i += 1
                continue
            ouvrant = next((o for o in ouvrants if texte.startswith(o[0], i)), None)
            if ouvrant:
                debut, genre, fin = ouvrant
                etat = "s" if genre == "s" else "b"
                ligne.extend(("s" if genre == "s" else "m") * len(debut))
                i += len(debut)
                continue
            ligne.append("c")
            i += 1
        elif etat == "l":
            ligne.append("m")
            i += 1
        elif etat == "b":
            if texte.startswith(fin, i):
                ligne.extend("m" * len(fin))
                i += len(fin)
                etat = "c"
            else:
                ligne.append("m")
                i += 1
        else:   # dans une chaîne
            if car == "\\" and i + 1 < n and texte[i + 1] != "\n":
                ligne.extend("ss")
                i += 2
            elif texte.startswith(fin, i):
                ligne.extend("s" * len(fin))
                i += len(fin)
                etat = "c"
            else:
                ligne.append("s")
                i += 1
    sortie.append("".join(ligne))
    return sortie


def selon_masque(masque, position, syntaxe_hors_chaine=CODE):
    genre = masque[position] if position < len(masque) else "c"
    return {"c": syntaxe_hors_chaine, "s": CHAINE, "m": COMMENTAIRE}[genre]


def hors_chaine(extension):
    return SYNTAXES.get(extension, Syntaxe()).hors_chaine
