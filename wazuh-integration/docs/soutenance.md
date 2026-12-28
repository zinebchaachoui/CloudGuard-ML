# Soutenance (membre 4)

## En 30 secondes
Nous comparons une regle Wazuh seule et la meme regle completee par un modele ML, sur les memes fenetres
de 5 minutes. Mon role : faire entrer les journaux et les predictions dans Wazuh, ecrire les regles et
garantir qu'une alerte remonte jusqu'aux evenements.

## Demonstration
1. `docker ps` : les trois conteneurs.
2. Dashboard CloudGuard.
3. Alerte `rule.id:100111` : montrer window_id, risk_score, model_version.
4. Chercher la fenetre par `data.window_id`, puis un evenement par `data.eventID`.
5. Cas negatif (report/results/trace.txt).
Preparer les captures avant : elles remplacent la demonstration si le PC plante.

## Questions probables
- **Pourquoi des fenetres de 5 minutes ?** Un acces isole est normal ; c'est l'accumulation qui est inhabituelle.
- **Qu'est-ce qu'une regle Wazuh ?** Une condition sur les champs decodes ; si elle est vraie, une alerte avec un niveau.
- **Qui decode le JSON ?** Le decodeur JSON integre ; aucun decodeur personnalise n'a ete necessaire.
- **Pourquoi le seuil est-il en Python ?** La regle lit la classe ; le seuil de M3 reste a un seul endroit.
- **Pourquoi OU ?** Pour retrouver des cas manques. Inconvenient : les fausses alertes ne peuvent pas diminuer.
- **Le ML est-il meilleur ?** En validation : 2 cas de plus detectes, 1 fausse alerte de plus. Ce n'est pas un resultat de test.
- **D'ou vient le seuil 5 de la regle ?** Du jeu d'entrainement.
- **Difference entre archives et alertes ?** Archives : tous les evenements. Alertes : ceux qui declenchent une regle.
- **Evitez-vous la fuite de donnees ?** Aucun label n'est envoye a Wazuh ni au modele a l'inference.
- **Sont-ce des journaux AWS reels ?** Non : version assainie avec identifiants et dates fictifs, rejouee en local.
- **Comment comptez-vous plusieurs alertes ?** Une fois par window_id, pour les deux configurations.
