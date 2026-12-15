# Cómo trabajamos en CAN-Secure

Todo cambio entra a `main` por un pull request revisado y con las pruebas en verde.
Así nadie pierde trabajo: en noviembre la interfaz gráfica, las pruebas unitarias y
el modo hardware se quedaron fuera de `main` porque un PR se hizo sobre una base vieja.

## Equipo

| Integrante | Rol | GitHub |
|---|---|---|
| Arturo Said González Mercado | Desarrollador, integrador, administrador del repositorio | MrDeveloper25 |
| Omar Francisco Moreno Zamora | Documentador, desarrollador | Omar-MZam |
| Andrés Maximiliano Manzo Padilla | Desarrollador, pruebas | jstNakani |
| Jorge Ernesto Lopez Arce Delgado | Tutor | — |

## Flujo de trabajo

1. Actualiza `main` antes de empezar:

   ```bash
   git checkout main
   git pull
   ```

2. Crea una rama por tarea desde `main`, con el tipo al inicio:

   | Prefijo | Para qué |
   |---|---|
   | `feat/` | Funcionalidad nueva |
   | `fix/` | Corrección de un error |
   | `test/` | Pruebas |
   | `docs/` | Documentación |
   | `chore/` | Orden del repositorio, dependencias, CI |

   ```bash
   git switch -c feat/alerta-fallos
   ```

3. Haz commits pequeños y frecuentes. El mensaje dice qué cambia, en español:
   `feat: enviar alerta autenticada al IDS`, `fix: corregir nombre de setup_vcan.sh`.

4. Sube la rama y abre el PR contra `main` en cuanto tengas algo que mostrar:

   ```bash
   git push -u origin feat/alerta-fallos
   ```

   Llena la plantilla del PR y enlaza la tarea o el issue.

5. Antes de pedir revisión, corre las pruebas desde la raíz del proyecto:

   ```bash
   python -m eval.manual_test --all
   ```

   Deben salir 14/14 PASS (o más, si agregaste pruebas).

6. Otro integrante revisa y aprueba el PR. Nadie aprueba su propio PR.

7. Si `main` avanzó mientras trabajabas, actualiza tu rama y resuelve los conflictos en ella:

   ```bash
   git fetch origin
   git merge origin/main
   ```

8. Se fusiona con **Squash and merge** y se borra la rama.

## Reglas

- Nadie hace push directo a `main`.
- No subir entornos virtuales (`.venv/`, `.venv-win/`), `__pycache__/` ni archivos de `results/`.
- La clave de demostración del repositorio es solo para pruebas; nunca uses claves reales.
- Las pruebas de ataque (spoofing, replay, DoS) se hacen solo en el bus virtual o en un banco de
  pruebas, nunca en un vehículo en marcha.
