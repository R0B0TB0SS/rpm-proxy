- `rpm-proxy renumber` fonctionne avec le Node.js de Debian. La commande s'arrêtait aussitôt, sans rien modifier, avec l'erreur « setegid() disabled: io_uring may be enabled ».
- Si seul le redémarrage de RPM échoue à la fin, le message le dit clairement, avec la commande à lancer.
- Après une coupure, relancer la même commande (`rpm-proxy renumber` ou `rpm-proxy rollback`) termine l'opération et redémarre RPM.


---
Archive signée (clé robotboss `80839d99f17ca042`). Installation : Paramètres → Mise à jour, ou `rpm-proxy update /root/rpm-proxy-1.0.3a.tar.gz`.
