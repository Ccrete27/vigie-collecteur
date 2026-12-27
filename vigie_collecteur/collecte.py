"""Le relevé d'un dépôt : dépendances, bibliothèques crypto importées, usages d'algorithmes, certificats,
configuration TLS livrée."""
import os
from collections import defaultdict
from dataclasses import dataclass, field

from . import algorithmes, appels, certificats, contexte, imports, manifestes, maven, parcours, tls

PREUVES_MAX = 50   # emplacements gardés par algorithme et par contexte ; le total est compté à part


@dataclass
class Inventaire:
    composants: list = field(default_factory=list)
    usages: dict = field(default_factory=lambda: defaultdict(list))     # clé → [(fichier, ligne, contexte)]
    totaux: dict = field(default_factory=lambda: defaultdict(int))      # clé → nombre de lignes
    par_contexte: dict = field(default_factory=lambda: defaultdict(int))  # (clé, contexte) → nombre de lignes
    imports: dict = field(default_factory=lambda: defaultdict(list))    # bibliothèque → [(fichier, ligne, contexte)]
    imports_totaux: dict = field(default_factory=lambda: defaultdict(int))
    imports_par_contexte: dict = field(default_factory=lambda: defaultdict(int))
    appels: dict = field(default_factory=lambda: defaultdict(int))      # (algorithme, bibliothèque) → nombre de lignes
    certificats: list = field(default_factory=list)                     # [(fichier, infos)]
    releve_maven: maven.Releve = field(default_factory=maven.Releve)
    autorites: list = field(default_factory=list)                       # [(fichier, nombre)], magasins d'autorités
    tls: list = field(default_factory=list)                             # [tls.Reglage]
    cles_privees: list = field(default_factory=list)                    # fichiers, jamais lus
    magasins: list = field(default_factory=list)                        # magasins de clés, jamais ouverts
    non_lus: list = field(default_factory=list)                         # [(fichier, type)], dépendances non lues
    illisibles: list = field(default_factory=list)                      # [(fichier, raison)]


def _noter(inventaire, cle, fichier, ligne, ou):
    inventaire.totaux[cle] += 1
    inventaire.par_contexte[(cle, ou)] += 1
    if inventaire.par_contexte[(cle, ou)] <= PREUVES_MAX:
        inventaire.usages[cle].append((fichier, ligne, ou))


def _noter_import(inventaire, cle, fichier, ligne, ou):
    inventaire.imports_totaux[cle] += 1
    inventaire.imports_par_contexte[(cle, ou)] += 1
    if inventaire.imports_par_contexte[(cle, ou)] <= PREUVES_MAX:
        inventaire.imports[cle].append((fichier, ligne, ou))


def collecter(racine):
    inventaire = Inventaire()
    composants, poms, listes = set(), [], {}
    chemins = parcours.fichiers(racine)
    for relatif in chemins:
        extension = os.path.splitext(relatif)[1].lower()
        lecteur = manifestes.lecteur(relatif)
        if os.path.basename(relatif) in (maven.NOM, maven.LISTE):
            texte = parcours.lire(racine, relatif)
            if texte is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            try:
                if os.path.basename(relatif) == maven.NOM:
                    poms.append(maven.lire(texte, relatif))
                else:
                    listes.update(maven.lire_liste(texte, relatif))
            except ValueError as erreur:
                inventaire.illisibles.append((relatif, str(erreur)))
        elif lecteur:
            texte = parcours.lire(racine, relatif)
            if texte is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            try:
                composants.update(lecteur(texte, relatif))
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as erreur:
                inventaire.illisibles.append((relatif, f"illisible ({type(erreur).__name__})"))
        elif extension in certificats.EXTENSIONS:
            octets = parcours.lire(racine, relatif, binaire=True)
            if octets is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            lus, illisibles, cle_privee = certificats.dans_le_fichier(
                octets, der_brut=extension in certificats.EXTENSIONS_DER)
            if len(lus) >= certificats.AUTORITES_MIN:
                inventaire.autorites.append((relatif, len(lus)))
            else:
                inventaire.certificats.extend((relatif, infos) for infos in lus)
            if illisibles:
                inventaire.illisibles.append((relatif, f"{illisibles} certificat(s) illisible(s)"))
            if cle_privee:
                inventaire.cles_privees.append(relatif)
        elif extension in certificats.EXTENSIONS_MAGASIN:
            inventaire.magasins.append(relatif)
        elif extension in algorithmes.EXTENSIONS_LUES or tls.candidat(relatif):
            texte = parcours.lire(racine, relatif)
            if texte is None:
                inventaire.illisibles.append((relatif, "trop lourd"))
                continue
            if tls.candidat(relatif):
                inventaire.tls.extend(tls.dans_le_fichier(relatif, texte))
            if extension in algorithmes.EXTENSIONS_LUES:
                _lire_le_code(inventaire, relatif, extension, texte)
    inventaire.releve_maven = maven.relever(poms, listes)
    inventaire.composants = sorted(manifestes.sans_doublons_pip(composants) | inventaire.releve_maven.composants)
    inventaire.non_lus = manifestes.non_lus([c for c in chemins if not contexte.est_un_test(c)],
                                            lambda c: parcours.lire(racine, c))
    return inventaire


# Une mention dans ces contextes n'appelle rien.
SANS_APPEL = (contexte.COMMENTAIRE, contexte.NOM, contexte.TRADUCTION)


def _contexte(ligne, masque, position, extension, hors_chaine, traduction):
    ou = contexte.selon_masque(masque, position, hors_chaine)
    if traduction and ou in (contexte.CHAINE, contexte.CONFIGURATION):
        return contexte.TRADUCTION
    if ou == contexte.CODE and contexte.est_un_nom_de_donnee(ligne, position, extension):
        return contexte.NOM
    return ou


def _lire_le_code(inventaire, relatif, extension, texte):
    test, traduction = contexte.est_un_test(relatif), contexte.est_une_traduction(relatif)
    hors_chaine = contexte.hors_chaine(extension)
    lignes = texte.splitlines()
    masques = None
    importees, lignes_d_import = set(), set()
    for cle, numero, (ligne_cle, colonne) in imports.dans_le_texte(lignes, extension):
        lignes_d_import.add(numero)
        if masques is None:
            masques = contexte.masques("\n".join(lignes), extension)
        # Un import dans un commentaire ou une chaîne n'en est pas un.
        if contexte.selon_masque(masques[ligne_cle - 1], colonne) == contexte.CODE:
            _noter_import(inventaire, cle, relatif, numero, contexte.TEST if test else contexte.CODE)
            importees.add(cle)
    par_nom = {}
    for cle, numero, colonne, nom in imports.sans_import(lignes, extension):
        if masques is None:
            masques = contexte.masques("\n".join(lignes), extension)
        if contexte.selon_masque(masques[numero - 1], colonne) != contexte.CODE:
            continue
        # Une seule preuve par fichier, et aucune si le fichier importe déjà la bibliothèque.
        if cle not in importees:
            _noter_import(inventaire, cle, relatif, numero, contexte.TEST if test else contexte.CODE)
            importees.add(cle)
        par_nom[nom] = cle
    noms = {nom: cle for nom, cle in appels.noms_lies(lignes, extension).items() if cle in importees} if importees else {}
    noms = {**par_nom, **noms}
    motif = appels.motif(noms)
    motifs = algorithmes.motifs_du_texte(texte)
    for numero, ligne in enumerate(lignes, 1) if motifs else ():
        trouvees = algorithmes.positions_dans_la_ligne(ligne, motifs)
        if not trouvees:
            continue
        if masques is None:
            masques = contexte.masques("\n".join(lignes), extension)
        masque = masques[numero - 1]
        for cle, positions in trouvees.items():
            if test:
                ou = contexte.TEST
            else:
                ou = max((_contexte(ligne, masque, p, extension, hors_chaine, traduction) for p in positions),
                         key=contexte.FORCE.get)
            _noter(inventaire, cle, relatif, numero, ou)
            # Une ligne d'import n'appelle rien.
            if ou not in SANS_APPEL and numero not in lignes_d_import:
                for bibliotheque in appels.dans_la_ligne(ligne, motif, noms,
                                                         lambda p, m=masque: p >= len(m) or m[p] == "c"):
                    inventaire.appels[(cle, bibliotheque)] += 1
