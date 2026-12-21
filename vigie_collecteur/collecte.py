"""Le relevé d'un dépôt : dépendances, usages d'algorithmes, certificats."""
import os
from collections import defaultdict
from dataclasses import dataclass, field

from . import algorithmes, certificats, contexte, manifestes, parcours

PREUVES_MAX = 50   # emplacements gardés par algorithme et par contexte ; le total est compté à part


@dataclass
class Inventaire:
    composants: list = field(default_factory=list)
    usages: dict = field(default_factory=lambda: defaultdict(list))     # clé → [(fichier, ligne, contexte)]
    totaux: dict = field(default_factory=lambda: defaultdict(int))      # clé → nombre de lignes
    par_contexte: dict = field(default_factory=lambda: defaultdict(int))  # (clé, contexte) → nombre de lignes
    certificats: list = field(default_factory=list)                     # [(fichier, infos)]
    cles_privees: list = field(default_factory=list)                    # fichiers, jamais lus
    illisibles: list = field(default_factory=list)                      # [(fichier, raison)]


def _noter(inventaire, cle, fichier, ligne, ou):
    inventaire.totaux[cle] += 1
    inventaire.par_contexte[(cle, ou)] += 1
    if inventaire.par_contexte[(cle, ou)] <= PREUVES_MAX:
        inventaire.usages[cle].append((fichier, ligne, ou))


def collecter(racine):
    inventaire = Inventaire()
    composants = set()
    for relatif in parcours.fichiers(racine):
        extension = os.path.splitext(relatif)[1].lower()
        lecteur = manifestes.lecteur(relatif)
        if lecteur:
            texte = parcours.lire(racine, relatif)
            if texte is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            try:
                composants.update(lecteur(texte, relatif))
            except (ValueError, KeyError, TypeError, AttributeError) as erreur:
                inventaire.illisibles.append((relatif, f"illisible ({type(erreur).__name__})"))
        elif extension in certificats.EXTENSIONS:
            octets = parcours.lire(racine, relatif, binaire=True)
            if octets is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            lus, illisibles, cle_privee = certificats.dans_le_fichier(
                octets, der_brut=extension in certificats.EXTENSIONS_DER)
            inventaire.certificats.extend((relatif, infos) for infos in lus)
            if illisibles:
                inventaire.illisibles.append((relatif, f"{illisibles} certificat(s) illisible(s)"))
            if cle_privee:
                inventaire.cles_privees.append(relatif)
        elif extension in algorithmes.EXTENSIONS_LUES:
            texte = parcours.lire(racine, relatif)
            if texte is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            _lire_le_code(inventaire, relatif, extension, texte)
    inventaire.composants = sorted(composants)
    return inventaire


def _lire_le_code(inventaire, relatif, extension, texte):
    test = contexte.est_un_test(relatif)
    hors_chaine = contexte.hors_chaine(extension)
    lignes = texte.splitlines()
    masques = None
    for numero, ligne in enumerate(lignes, 1):
        trouvees = algorithmes.positions_dans_la_ligne(ligne)
        if not trouvees:
            continue
        if masques is None:
            masques = contexte.masques("\n".join(lignes), extension)
        masque = masques[numero - 1]
        for cle, positions in trouvees.items():
            if test:
                ou = contexte.TEST
            else:
                ou = max((contexte.selon_masque(masque, p, hors_chaine) for p in positions),
                         key=contexte.FORCE.get)
            _noter(inventaire, cle, relatif, numero, ou)
