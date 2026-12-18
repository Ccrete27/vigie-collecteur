"""Le parcours du dépôt : quels fichiers sont lus, et jusqu'où.

Les liens symboliques ne sont jamais suivis : un lien pourrait mener hors du
dépôt. Les dossiers de dépendances installées, de construction et d'outils sont
sautés : les dépendances se lisent dans les fichiers de verrouillage.
"""
import os

DOSSIERS_SAUTES = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "target", "dist", "build", ".gradle", ".idea", ".vscode",
})
TAILLE_LUE_MAX = 2 * 1024 * 1024   # au-delà, un fichier n'est pas lu (fichier généré, données)


def fichiers(racine):
    """Les fichiers ordinaires du dépôt, en chemins relatifs « a/b.py », triés."""
    trouves = []
    for dossier, sous_dossiers, noms in os.walk(racine, followlinks=False):
        sous_dossiers[:] = sorted(d for d in sous_dossiers if d not in DOSSIERS_SAUTES)
        for nom in noms:
            chemin = os.path.join(dossier, nom)
            if os.path.islink(chemin) or not os.path.isfile(chemin):
                continue
            trouves.append(os.path.relpath(chemin, racine).replace(os.sep, "/"))
    return sorted(trouves)


def lire(racine, relatif, binaire=False):
    """Le contenu d'un fichier, ou None s'il est trop lourd ou illisible."""
    chemin = os.path.join(racine, relatif)
    try:
        if os.path.getsize(chemin) > TAILLE_LUE_MAX:
            return None
        with open(chemin, "rb") as f:
            octets = f.read(TAILLE_LUE_MAX + 1)
    except OSError:
        return None
    if binaire:
        return octets
    return octets.decode("utf-8", errors="replace")
