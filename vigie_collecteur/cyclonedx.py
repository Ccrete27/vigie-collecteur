"""Le CBOM CycloneDX 1.6 : dépendances (avec purl), bibliothèques crypto importées,
biens cryptographiques et configuration TLS livrée.

Le document ne contient aucune ligne de code : pour chaque usage, seulement le
fichier et le numéro de ligne.
"""
import uuid
from collections import Counter, defaultdict

from . import __version__, algorithmes, imports, tls

DEPOT_DU_COLLECTEUR = "https://github.com/Ccrete27/vigie-collecteur"


def _ref_algorithme(cle):
    return f"crypto/algorithme/{cle}"


def _bibliotheques(composants):
    par_purl = defaultdict(list)
    for c in composants:
        par_purl[c.purl].append(c)
    sortie = []
    for purl in sorted(par_purl):
        premier = par_purl[purl][0]
        element = {"type": "library", "bom-ref": purl, "name": premier.nom, "purl": purl}
        if premier.version:
            element["version"] = premier.version
        if premier.espace:
            element["group"] = premier.espace
        element["evidence"] = {"occurrences": [{"location": f} for f in sorted({c.fichier for c in par_purl[purl]})]}
        exigences = sorted({c.exigence for c in par_purl[purl] if c.exigence})
        if exigences:
            element["properties"] = [{"name": "vigie:exigence", "value": e} for e in exigences]
        sortie.append(element)
    return sortie


def _importees(inventaire):
    """Une bibliothèque crypto que le code importe : un composant « library » sans
    version (la version se lit dans les dépendances déclarées), marqué
    vigie:preuve = import, avec chaque import en preuve."""
    sortie = []
    for cle in sorted(inventaire.imports):
        b = imports.PAR_CLE[cle]
        element = {"type": "library", "bom-ref": f"import/{cle}", "name": b.nom}
        if b.purl:
            element["purl"] = b.purl
        element["evidence"] = {"occurrences": [{"location": f, "line": n, "additionalContext": ou}
                                               for f, n, ou in inventaire.imports[cle]]}
        par_contexte = sorted((ou, n) for (k, ou), n in inventaire.imports_par_contexte.items() if k == cle)
        element["properties"] = [{"name": "vigie:preuve", "value": "import"},
                                 {"name": "vigie:imports", "value": str(inventaire.imports_totaux[cle])},
                                 *({"name": f"vigie:imports:{ou}", "value": str(n)} for ou, n in par_contexte)]
        sortie.append(element)
    return sortie


def _protocoles(inventaire, presents):
    """Une configuration TLS : un bien « protocol » par source et par fichier.
    Les groupes reconnus renvoient aux algorithmes du document."""
    sortie = []
    for n, r in enumerate(inventaire.tls, 1):
        proprietes = {"type": "tls"}
        numeros = [tls.NUMEROS[v] for v in r.versions if v in tls.NUMEROS]
        if len(r.versions) == 1 and numeros and not r.toutes_versions:
            proprietes["version"] = numeros[0]
        if r.suites:
            proprietes["cipherSuites"] = [{"name": s} for s in r.suites]
        refs = sorted({_ref_algorithme(cle) for g in r.groupes for cle in algorithmes.dans_la_ligne(g)
                       if cle in presents})
        if refs:
            proprietes["cryptoRefArray"] = refs
        valeurs = [("vigie:preuve", "configuration"), ("vigie:tls:source", r.source),
                   ("vigie:tls:versions", ",".join(r.versions)),
                   ("vigie:tls:versions-refusees", ",".join(r.versions_refusees)),
                   ("vigie:tls:toutes-versions", "oui" if r.toutes_versions else ""),
                   ("vigie:tls:groupes", ",".join(r.groupes)),
                   ("vigie:tls:exclus", ",".join(r.exclus))]
        sortie.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/tls/{n}",
            "name": f"Configuration TLS ({tls.LIBELLES[r.source]})",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": proprietes},
            "evidence": {"occurrences": [{"location": r.fichier, "line": ligne, "additionalContext": "configuration"}
                                         for ligne in sorted(set(r.lignes))]},
            "properties": [{"name": nom, "value": valeur} for nom, valeur in valeurs if valeur],
        })
    return sortie


def _fournisseurs(inventaire):
    """Les dépendances « provides » de CycloneDX : la bibliothèque importée fournit
    l'algorithme appelé à travers elle."""
    par_bibliotheque = defaultdict(set)
    for algorithme, bibliotheque in inventaire.appels:
        par_bibliotheque[bibliotheque].add(_ref_algorithme(algorithme))
    return [{"ref": f"import/{b}", "provides": sorted(par_bibliotheque[b])} for b in sorted(par_bibliotheque)]


def _dependances_manquantes(inventaire):
    """Ce que l'inventaire des dépendances n'a pas pu lire : sans cela, un CBOM
    court passerait pour un produit sans dépendances."""
    return [{"name": f"vigie:dependances-non-lues:{genre}", "value": str(n)}
            for genre, n in sorted(Counter(genre for _, genre in inventaire.non_lus).items())]


def _autorites(inventaire):
    """Les certificats laissés de côté parce qu'ils viennent d'un magasin d'autorités."""
    total = sum(n for _, n in inventaire.autorites)
    return [{"name": "vigie:certificats-d-autorites", "value": str(total)}] if total else []


def _algorithme(cle, emplacements, total, par_contexte, oid_inconnu="", appels=()):
    if cle in algorithmes.PAR_CLE:
        a = algorithmes.PAR_CLE[cle]
        nom, primitive, famille, oid, niveau = a.nom, a.primitive, a.famille, a.oid, a.niveau_quantique
    else:
        nom, primitive, famille, oid, niveau = f"Algorithme {oid_inconnu}", "unknown", "inconnue", oid_inconnu, None
    proprietes = {"primitive": primitive}
    if niveau is not None:
        proprietes["nistQuantumSecurityLevel"] = niveau
    crypto = {"assetType": "algorithm", "algorithmProperties": proprietes}
    if oid:
        crypto["oid"] = oid
    occurrences = []
    for fichier, ligne, ou in emplacements:
        occurrence = {"location": fichier}
        if ligne:
            occurrence["line"] = ligne
        if ou:
            occurrence["additionalContext"] = ou
        occurrences.append(occurrence)
    return {
        "type": "cryptographic-asset", "bom-ref": _ref_algorithme(cle), "name": nom,
        "cryptoProperties": crypto,
        "evidence": {"occurrences": occurrences},
        "properties": [{"name": "vigie:famille", "value": famille},
                       {"name": "vigie:occurrences", "value": str(total)},
                       *({"name": f"vigie:occurrences:{ou}", "value": str(n)}
                         for ou, n in sorted(par_contexte.items())),
                       *({"name": f"vigie:appels:{b}", "value": str(n)} for b, n in sorted(appels))],
    }


def document(inventaire, produit="", version_produit="", horodatage="", numero_serie=""):
    usages = {cle: list(v) for cle, v in inventaire.usages.items()}
    totaux = dict(inventaire.totaux)
    par_contexte = defaultdict(dict)
    for (cle, ou), n in inventaire.par_contexte.items():
        par_contexte[cle][ou] = n
    materiaux, certificats = [], []
    for n, (fichier, infos) in enumerate(inventaire.certificats, 1):
        cle, parametre = algorithmes.selon_oid(infos["cle"])
        cle = cle or f"oid-{infos['cle']}"
        refs_signature = []
        cle_signature, _ = algorithmes.selon_oid(infos["signature"])
        cle_signature = cle_signature or f"oid-{infos['signature']}"
        refs_signature.append(cle_signature)
        faible = algorithmes.OID_SIGNATURE.get(infos["signature"])
        if faible:
            refs_signature.append(faible)
        for k in {cle, *refs_signature}:
            usages.setdefault(k, []).append((fichier, 0, "certificat"))
            totaux[k] = totaux.get(k, 0) + 1
            par_contexte[k]["certificat"] = par_contexte[k].get("certificat", 0) + 1
        nom_cle = parametre or algorithmes.COURBES.get(infos["parametre"]) or ""
        materiau = {
            "type": "cryptographic-asset", "bom-ref": f"crypto/cle-publique/{n}",
            "name": " ".join(filter(None, ["Clé publique", algorithmes.PAR_CLE[cle].nom if cle in algorithmes.PAR_CLE
                                           else infos["cle"], nom_cle])),
            "cryptoProperties": {"assetType": "related-crypto-material", "oid": infos["cle"],
                                 "relatedCryptoMaterialProperties": {"type": "public-key",
                                                                     "algorithmRef": _ref_algorithme(cle)}},
            "evidence": {"occurrences": [{"location": fichier}]},
        }
        if infos["taille"]:
            materiau["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = infos["taille"]
        materiaux.append(materiau)
        certificats.append({
            "type": "cryptographic-asset", "bom-ref": f"crypto/certificat/{n}", "name": f"Certificat {n}",
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "certificateFormat": "X.509",
                "signatureAlgorithmRef": _ref_algorithme(cle_signature),
                "subjectPublicKeyRef": f"crypto/cle-publique/{n}"}},
            "evidence": {"occurrences": [{"location": fichier}]},
        })
    biens = [_algorithme(cle, usages[cle], totaux[cle], par_contexte[cle],
                         oid_inconnu=cle[4:] if cle.startswith("oid-") else "",
                         appels=[(b, n) for (a, b), n in inventaire.appels.items() if a == cle])
             for cle in sorted(usages)]
    produit_element = {"type": "application", "bom-ref": "produit", "name": produit or "produit"}
    if version_produit:
        produit_element["version"] = version_produit
    fournisseurs = _fournisseurs(inventaire)
    manques = _dependances_manquantes(inventaire) + _autorites(inventaire)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{numero_serie or uuid.uuid4()}",
        "version": 1,
        "metadata": {
            **({"timestamp": horodatage} if horodatage else {}),
            "tools": {"components": [{
                "type": "application", "name": "vigie-collecteur", "version": __version__,
                "externalReferences": [{"type": "vcs", "url": DEPOT_DU_COLLECTEUR}]}]},
            "component": produit_element,
            **({"properties": manques} if manques else {}),
        },
        "components": (_bibliotheques(inventaire.composants) + _importees(inventaire) + biens + materiaux
                       + certificats + _protocoles(inventaire, usages)),
        **({"dependencies": fournisseurs} if fournisseurs else {}),
    }
