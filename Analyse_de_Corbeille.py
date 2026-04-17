#!/usr/bin/env python3
"""
Windows Recycle Bin Parser
Analyse · Récupère · Exporte · Forensics
Usage: python recycle_parser.py --list --stats --export
"""

import os
import struct
import datetime
import csv
import argparse
from pathlib import Path


# ══════════════════════════════════════════════════════════
#  CORE FUNCTIONS
# ══════════════════════════════════════════════════════════

def get_recycle_paths():
    """Retourne tous les chemins $Recycle.Bin accessibles."""
    drives = [f"{chr(d)}:\\" for d in range(65, 91)
              if os.path.exists(f"{chr(d)}:\\")]
    return [os.path.join(d, "$Recycle.Bin") for d in drives
            if os.path.exists(os.path.join(d, "$Recycle.Bin"))]


def parse_i_file(filepath):
    """Parse un fichier $I et retourne ses métadonnées."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        if len(data) < 24:
            return None

        version   = struct.unpack_from("<q", data, 0)[0]
        file_size = struct.unpack_from("<q", data, 8)[0]
        filetime  = struct.unpack_from("<q", data, 16)[0]

        EPOCH_DIFF = 116444736000000000
        deleted_at = datetime.datetime(1970, 1, 1) + datetime.timedelta(
            microseconds=(filetime - EPOCH_DIFF) / 10
        )

        if version == 1:
            raw_path = data[24:544]
        else:
            path_len = struct.unpack_from("<i", data, 24)[0]
            raw_path = data[28: 28 + path_len * 2]

        original_path = raw_path.decode("utf-16-le").rstrip("\x00")

        return {
            "original_path": original_path,
            "file_size":     file_size,
            "deleted_at":    deleted_at.strftime("%Y-%m-%d %H:%M:%S"),
            "version":       version,
            "i_file":        filepath,
        }
    except Exception as e:
        return {"error": str(e), "i_file": filepath}


def parse_all(sid_filter=None):
    """Parcourt toute la corbeille et retourne les entrées valides."""
    results = []
    for rb in get_recycle_paths():
        try:
            for root, _, files in os.walk(rb):
                if sid_filter and sid_filter not in root:
                    continue
                for filename in files:
                    if not filename.startswith("$I"):
                        continue
                    i_path = os.path.join(root, filename)
                    r_path = os.path.join(root, "$R" + filename[2:])
                    entry = parse_i_file(i_path)
                    if entry and "error" not in entry:
                        entry["r_exists"] = os.path.exists(r_path)
                        entry["r_path"]   = r_path
                        results.append(entry)
        except PermissionError:
            print(f"  ⚠️  Accès refusé : {rb}  (relancer en Administrateur)")
    return results


# ══════════════════════════════════════════════════════════
#  OPTIONS
# ══════════════════════════════════════════════════════════

def opt_list(results):
    """--list : affiche tous les éléments supprimés."""
    print(f"\n{'═'*65}")
    print(f"  {len(results)} élément(s) trouvé(s) dans la corbeille")
    print(f"{'═'*65}")
    for i, e in enumerate(results, 1):
        size_kb = e["file_size"] / 1024
        r_status = "✅ présent" if e["r_exists"] else "❌ absent"
        print(f"\n[{i}]")
        print(f"  📄 Chemin    : {e['original_path']}")
        print(f"  🗓️  Supprimé  : {e['deleted_at']}")
        print(f"  💾 Taille    : {size_kb:.2f} Ko  ({e['file_size']} octets)")
        print(f"  📁 Fichier $R : {r_status}")
        if e.get("verbose"):
            print(f"  🔖 Version $I : {e['version']}")
            print(f"  📂 Fichier $I : {e['i_file']}")


def opt_stats(results):
    """--stats : affiche les statistiques globales."""
    total_size = sum(e["file_size"] for e in results)
    recoverable = sum(1 for e in results if e["r_exists"])
    from collections import Counter
    exts = Counter(
        Path(e["original_path"]).suffix.lower() or "(sans extension)"
        for e in results
    )
    most_common = exts.most_common(3)
    sorted_by_date = sorted(results, key=lambda x: x["deleted_at"], reverse=True)

    print(f"\n{'─'*45}")
    print("  📈  STATISTIQUES")
    print(f"{'─'*45}")
    print(f"  Fichiers trouvés    : {len(results)}")
    print(f"  Taille totale       : {total_size / (1024**2):.2f} Mo")
    print(f"  Récupérables ($R ✅) : {recoverable} / {len(results)}")
    print(f"  Extensions fréq.    : {', '.join(f'{ext}({n})' for ext, n in most_common)}")
    if sorted_by_date:
        print(f"  Suppression récente : {sorted_by_date[0]['deleted_at']}")
    sids = {os.path.basename(os.path.dirname(e["i_file"])) for e in results}
    print(f"  SIDs uniques        : {len(sids)}")
    print(f"{'─'*45}")


def opt_search(results, keyword):
    """--search : filtre par nom ou extension."""
    keyword = keyword.lower()
    found = [e for e in results
             if keyword in e["original_path"].lower()]
    print(f"\n  🔍 Recherche '{keyword}' → {len(found)} résultat(s)\n")
    for e in found:
        print(f"  📄 {e['original_path']}  [{e['deleted_at']}]")
    return found


def opt_export(results, output="corbeille_export.csv"):
    """--export : exporte en CSV."""
    if not results:
        print("  ⚠️  Aucune donnée à exporter.")
        return
    fields = ["original_path", "file_size", "deleted_at",
              "r_exists", "version", "i_file"]
    with open(output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields,
                                extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)
    print(f"\n  ✅ Export sauvegardé → {output}  ({len(results)} lignes)")


def opt_recover(results, target_dir):
    """--recover : restaure les fichiers récupérables vers target_dir."""
    import shutil
    os.makedirs(target_dir, exist_ok=True)
    count = 0
    for e in results:
        if e["r_exists"]:
            ext  = Path(e["original_path"]).suffix
            name = Path(e["original_path"]).stem
            dest = os.path.join(target_dir, f"{name}_recovered{ext}")
            try:
                shutil.copy2(e["r_path"], dest)
                print(f"  ✅ Restauré : {dest}")
                count += 1
            except Exception as err:
                print(f"  ❌ Erreur   : {e['r_path']} → {err}")
    print(f"\n  {count} fichier(s) restauré(s) dans '{target_dir}'")


def opt_timeline(results):
    """--timeline : affiche une chronologie des suppressions."""
    sorted_entries = sorted(results, key=lambda x: x["deleted_at"])
    print(f"\n  🕐 TIMELINE DES SUPPRESSIONS\n  {'─'*50}")
    for e in sorted_entries:
        name = Path(e["original_path"]).name
        size = f"{e['file_size']/1024:.1f} Ko"
        r    = "✅" if e["r_exists"] else "❌"
        print(f"  {e['deleted_at']}  {r}  {name:<35} {size}")


def opt_verbose(results):
    """--verbose : ajoute les détails $I/$R à chaque entrée."""
    for e in results:
        e["verbose"] = True


# ══════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        prog="recycle_parser",
        description="🗑️  Windows Recycle Bin Parser — Forensics & Récupération",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  python recycle_parser.py --list
  python recycle_parser.py --list --stats --export
  python recycle_parser.py --search .docx --export
  python recycle_parser.py --sid S-1-5-21-... --timeline
  python recycle_parser.py --recover ./restaures
        """
    )

    parser.add_argument("--list",     action="store_true",
                        help="Lister tous les éléments supprimés")
    parser.add_argument("--stats",    action="store_true",
                        help="Afficher les statistiques globales")
    parser.add_argument("--export",   nargs="?", const="corbeille_export.csv",
                        metavar="FICHIER",
                        help="Exporter en CSV (défaut: corbeille_export.csv)")
    parser.add_argument("--search",   metavar="MOT_CLÉ",
                        help="Filtrer par nom ou extension (ex: .docx)")
    parser.add_argument("--sid",      metavar="SID",
                        help="Filtrer par SID utilisateur")
    parser.add_argument("--recover",  metavar="DOSSIER",
                        help="Restaurer les fichiers $R vers DOSSIER")
    parser.add_argument("--timeline", action="store_true",
                        help="Afficher la chronologie des suppressions")
    parser.add_argument("--verbose",  action="store_true",
                        help="Mode détaillé (version $I, chemins complets)")

    args = parser.parse_args()

    # Si aucune option → afficher l'aide
    if not any(vars(args).values()):
        parser.print_help()
        return

    print("\n🗑️   Windows Recycle Bin Parser")
    print("⚠️   Exécuter en tant qu'Administrateur pour un accès complet\n")

    results = parse_all(sid_filter=args.sid)

    if not results:
        print("  Corbeille vide ou inaccessible.")
        return

    if args.verbose:
        opt_verbose(results)

    if args.list:
        opt_list(results)

    if args.stats:
        opt_stats(results)

    if args.search:
        results = opt_search(results, args.search)

    if args.timeline:
        opt_timeline(results)

    if args.recover:
        opt_recover(results, args.recover)

    if args.export:
        opt_export(results, args.export)


if __name__ == "__main__":
    main()