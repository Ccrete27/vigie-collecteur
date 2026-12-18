"""Collecteur Vigie : inventaire cryptographique d'un dépôt de code.

Il lit le dépôt sans rien modifier, n'ouvre aucune connexion réseau et
n'exécute rien de ce qu'il lit. Il produit un CBOM CycloneDX 1.6 que l'éditeur
relit avant de le déposer dans son espace Vigie.
"""
__version__ = "0.1.0"
