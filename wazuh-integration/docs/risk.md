# Risque etudie (brouillon a valider avec M2)

**Service** : stockage objet MinIO (laboratoire local, documents fictifs).

**Identites** : employee, manager, finance-user, external-user, backup-service (et cloudguard-admin).

**Ressources** : buckets `public`, `finance`, `confidentiel` (les deux derniers sont sensibles).

**Activites normales** : consultation courante de documents, travail de la finance, sauvegarde autorisee (beaucoup de lectures en peu de temps).

**Activites suspectes** : rafale de lectures sur des fichiers publics, sensibles ou financiers ; tentatives d'acces refusees en serie.

**Consequences possibles** : fuite de donnees financieres ou confidentielles, reconnaissance des droits, cout de transfert, atteinte a la reputation.

**Cause de fausses alertes** : la sauvegarde autorisee ressemble a une exfiltration.

**Etiquettes** : une etiquette 1 signifie "scenario suspect joue volontairement", pas une attaque averee.

## Reference (fenetres de 5 minutes par compte)

| Regle | Condition | Niveau |
|---|---|---|
| 100101 (B1) | failed_requests >= 3 | 8 |
| 100102 (B2) | get_count >= 10 | 7 |
| 100103 (B3) | bytes_downloaded >= 10 000 000 | 7 |
| 100111 (ML) | prediction = suspicious | 10 |

Enrichie = (B1 ou B2 ou B3) ou ML. Wazuh ne declenche qu'une regle de reference par fenetre.

### Calibrage sur les 43 fenetres pilot01 (developpement)
22 detectees, 6 fausses alertes (toutes `authorized_backup`), 1 manquee, 14 vrais negatifs.
Precision 0,79 ; rappel 0,96. Calcul reproduit en Python, pas encore dans Wazuh.
Ces chiffres ne sont PAS une evaluation : les seuils ont ete choisis sur ces donnees.
L'evaluation finale demande un jeu de test separe.
