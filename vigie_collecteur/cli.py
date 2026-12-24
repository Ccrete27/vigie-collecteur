"""vigie-collecteur CHEMIN [--sortie FICHIER] [--produit NOM] [--version VERSION]

Le CBOM va dans le fichier demandé (ou sur la sortie standard) ; le résumé
pour l'éditeur va sur la sortie d'erreur.
"""
import argparse
import json
import os
import sys
from datetime import UTC, datetime

from . import __version__, algorithmes, collecte, cyclonedx, imports, manifestes, maven, tls


def _dependances(inventaire):
    """Le nombre de dépendances, et ce qui manque à ce nombre."""
    lignes = [f"Dépendances : {len({c.purl for c in inventaire.composants})}"]
    if inventaire.releve_maven.directes:
        lignes.append(f"  Maven : seules les dépendances directes sont lues dans {len(inventaire.releve_maven.directes)} pom.xml "
                      f"(ex. {inventaire.releve_maven.directes[0]}).")
        lignes.append(f"  Pour les avoir toutes, lancez « {maven.COMMANDE} » à la racine, puis relancez le collecteur.")
    for liste, pom in inventaire.releve_maven.perimees:
        lignes.append(f"  Attention, {liste} ne correspond plus à {pom} : relancez la commande Maven.")
    for liste, projet in inventaire.releve_maven.inconnues:
        lignes.append(f"  Attention, {liste} : aucun pom.xml du dépôt ne décrit {projet}, cette liste n'est pas lue.")
    sans_version = {c.purl for c in inventaire.composants if not c.version and c.type == "maven"}
    if sans_version:
        lignes.append(f"  Maven : {len(sans_version)} sans version, car le dépôt ne la donne pas (ex. {min(sans_version)})")
    non_figes = {c.purl: c for c in inventaire.composants if not c.version and c.type == "pypi"}
    if non_figes:
        c = non_figes[min(non_figes)]
        lignes.append(f"  Python : {len(non_figes)} sans version exacte (ex. {c.nom}{c.exigence}, {c.fichier}). Pour les fixer, écrivez "
                      "« pip freeze > requirements-installe.txt » à côté, depuis l'environnement du produit")
    par_type = {}
    for fichier, genre in inventaire.non_lus:
        par_type.setdefault(genre, []).append(fichier)
    for genre, fichiers in sorted(par_type.items()):
        raison = "" if genre in manifestes.SANS_LECTEUR else " sans fichier de verrouillage"
        lignes.append(f"  Attention, dépendances non lues : {len(fichiers)} {genre}{raison} (ex. {fichiers[0]})")
    return lignes


def resume(inventaire):
    lignes = _dependances(inventaire)
    importees = [f"{imports.PAR_CLE[cle].nom} ({inventaire.imports_totaux[cle]})" for cle in sorted(inventaire.imports)]
    lignes.append(f"Bibliothèques crypto importées : {', '.join(importees) if importees else 'aucune'}")
    appels = [f"{algorithmes.PAR_CLE[a].nom} par {imports.PAR_CLE[b].nom} ({n})"
              for (a, b), n in sorted(inventaire.appels.items()) if a in algorithmes.PAR_CLE]
    lignes.append(f"Algorithmes appelés à travers une bibliothèque : {', '.join(appels) if appels else 'aucun'}")
    for famille, titre in ((algorithmes.VULNERABLE, "Vulnérables à un ordinateur quantique"),
                           (algorithmes.HYBRIDE, "Échange hybride"),
                           (algorithmes.POST_QUANTIQUE, "Post-quantiques"),
                           (algorithmes.FAIBLE, "Déjà faibles")):
        trouves = [f"{a.nom} ({inventaire.totaux[a.cle]})" for a in algorithmes.CATALOGUE
                   if a.famille == famille and inventaire.totaux.get(a.cle)]
        lignes.append(f"{titre} : {', '.join(trouves) if trouves else 'aucun'}")
    lignes.append(f"Certificats : {len(inventaire.certificats)}")
    for fichier, nombre in inventaire.autorites:
        lignes.append(f"  Magasin d'autorités laissé de côté : {fichier} ({nombre} certificats)")
    lignes.append(f"Configurations TLS : {len(inventaire.tls)}")
    for r in inventaire.tls:
        versions = ", ".join(r.versions) or "non écrites"
        if r.toutes_versions:
            versions = "toutes" + (f" sauf {', '.join(r.versions_refusees)}" if r.versions_refusees else "")
        elif r.versions_refusees:
            versions += f" ; refusées : {', '.join(r.versions_refusees)}"
        lignes.append(f"  {tls.LIBELLES[r.source]}, {r.fichier} : versions {versions}")
    for fichier in inventaire.cles_privees:
        lignes.append(f"Attention, clé privée dans le dépôt : {fichier}. Elle n'a pas été lue et n'entre pas dans le CBOM.")
    for fichier in inventaire.magasins:
        lignes.append(f"Attention, magasin de clés dans le dépôt : {fichier}. Il n'a pas été ouvert, ses certificats ne sont pas dans le CBOM.")
    for fichier, raison in inventaire.illisibles:
        lignes.append(f"Non lu : {fichier} ({raison})")
    lignes.append("Relisez le CBOM avant de le déposer : il ne contient que des noms de fichiers et des numéros de ligne.")
    return "\n".join(lignes)


def main(arguments=None):
    analyse = argparse.ArgumentParser(prog="vigie-collecteur", description=__doc__.splitlines()[0])
    analyse.add_argument("chemin", help="le dossier du dépôt à inventorier")
    analyse.add_argument("--sortie", help="fichier où écrire le CBOM (sinon : sortie standard)")
    analyse.add_argument("--produit", default="", help="nom du produit")
    analyse.add_argument("--version-produit", default="", help="version du produit")
    analyse.add_argument("--version", action="version", version=f"vigie-collecteur {__version__}")
    options = analyse.parse_args(arguments)
    if not os.path.isdir(options.chemin):
        analyse.error(f"pas un dossier : {options.chemin}")
    inventaire = collecte.collecter(options.chemin)
    horodatage = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    texte = json.dumps(cyclonedx.document(inventaire, options.produit, options.version_produit, horodatage),
                       ensure_ascii=False, indent=2) + "\n"
    if options.sortie:
        with open(options.sortie, "w", encoding="utf-8") as f:
            f.write(texte)
    else:
        sys.stdout.write(texte)
    print(resume(inventaire), file=sys.stderr)
    return 0
