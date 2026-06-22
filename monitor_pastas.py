#!/usr/bin/env python3
import argparse
import glob as globlib
import json
import os
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class FolderProfile:
    key: str
    path_template: str
    scope: str
    purpose: str
    cleanup_level: str
    cleanup_note: str


@dataclass
class PathStats:
    size: int = 0
    files: int = 0
    dirs: int = 0
    errors: int = 0


@dataclass(frozen=True)
class SmartPattern:
    key: str
    path_template: str
    purpose: str
    cleanup_level: str
    cleanup_note: str


WATCHLIST: List[FolderProfile] = [
    FolderProfile(
        key="temp-user",
        path_template="%TEMP%",
        scope="usuario",
        purpose="Arquivos temporarios de apps do usuario.",
        cleanup_level="safe",
        cleanup_note="Normalmente pode apagar sem impacto serio.",
    ),
    FolderProfile(
        key="crash-dumps",
        path_template="%LOCALAPPDATA%\\CrashDumps",
        scope="usuario",
        purpose="Relatorios de falhas de aplicativos.",
        cleanup_level="safe",
        cleanup_note="Pode apagar se nao precisar investigar erros antigos.",
    ),
    FolderProfile(
        key="windows-temp",
        path_template="%SystemRoot%\\Temp",
        scope="sistema",
        purpose="Temporarios de processos do Windows e instalacoes.",
        cleanup_level="caution",
        cleanup_note="Pode apagar arquivos antigos; alguns em uso falham.",
    ),
    FolderProfile(
        key="softwaredistribution-download",
        path_template="%SystemRoot%\\SoftwareDistribution\\Download",
        scope="sistema",
        purpose="Cache do Windows Update.",
        cleanup_level="caution",
        cleanup_note="Pode apagar, mas pode forcar novo download de updates.",
    ),
    FolderProfile(
        key="prefetch",
        path_template="%SystemRoot%\\Prefetch",
        scope="sistema",
        purpose="Dados de aceleracao de abertura de apps.",
        cleanup_level="avoid",
        cleanup_note="Evite apagar; ganho de espaco costuma ser baixo.",
    ),
    FolderProfile(
        key="downloads",
        path_template="%USERPROFILE%\\Downloads",
        scope="usuario",
        purpose="Arquivos baixados manualmente.",
        cleanup_level="caution",
        cleanup_note="Revise antes de apagar para evitar perda de arquivos.",
    ),
    FolderProfile(
        key="adobe-media-cache",
        path_template="%APPDATA%\\Adobe\\Common\\Media Cache Files",
        scope="usuario",
        purpose="Cache de arquivos de midia do Adobe (Premiere/After Effects).",
        cleanup_level="safe",
        cleanup_note="Seguro apagar; o Adobe gera novamente se precisar.",
    ),
    FolderProfile(
        key="drivefs-canceled-uploads",
        path_template="%LOCALAPPDATA%\\Google\\DriveFS\\canceled_uploads",
        scope="usuario",
        purpose="Uploads cancelados/incompletos do Google Drive Desktop.",
        cleanup_level="safe",
        cleanup_note="Seguro apagar; sao fragmentos de uploads falhos.",
    ),
]


USER_HEAVY_ROOTS = [
    "%USERPROFILE%",
    "%LOCALAPPDATA%",
    "%APPDATA%",
]

SYSTEM_HEAVY_ROOTS = [
    "%SystemRoot%",
    "%ProgramData%",
]


SMART_PATTERNS: List[SmartPattern] = [
    SmartPattern(
        key="windows-delivery-optimization",
        path_template="%SystemRoot%\\SoftwareDistribution\\DeliveryOptimization",
        purpose="Cache de distribuicao de updates do Windows.",
        cleanup_level="caution",
        cleanup_note="Pode apagar; updates podem baixar novamente.",
    ),
    SmartPattern(
        key="inet-cache",
        path_template="%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache",
        purpose="Cache de navegacao e componentes web do sistema.",
        cleanup_level="safe",
        cleanup_note="Normalmente seguro com apps fechados.",
    ),
    SmartPattern(
        key="thumbnails",
        path_template="%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer",
        purpose="Cache de miniaturas (thumbcache).",
        cleanup_level="safe",
        cleanup_note="Seguro; miniaturas serao recriadas.",
    ),
    SmartPattern(
        key="directx-cache",
        path_template="%LOCALAPPDATA%\\D3DSCache",
        purpose="Cache de shaders do DirectX.",
        cleanup_level="safe",
        cleanup_note="Seguro; pode aumentar tempo de abertura de jogos na primeira execucao.",
    ),
    SmartPattern(
        key="nvidia-dxcache",
        path_template="%LOCALAPPDATA%\\NVIDIA\\DXCache",
        purpose="Cache de shaders da NVIDIA.",
        cleanup_level="safe",
        cleanup_note="Seguro com apps 3D/jogos fechados.",
    ),
    SmartPattern(
        key="nvidia-glcache",
        path_template="%LOCALAPPDATA%\\NVIDIA\\GLCache",
        purpose="Cache OpenGL da NVIDIA.",
        cleanup_level="safe",
        cleanup_note="Seguro com apps 3D/jogos fechados.",
    ),
    SmartPattern(
        key="vscode-cache",
        path_template="%APPDATA%\\Code\\Cache",
        purpose="Cache do VS Code.",
        cleanup_level="safe",
        cleanup_note="Seguro; o editor recria quando necessario.",
    ),
    SmartPattern(
        key="vscode-cached-data",
        path_template="%APPDATA%\\Code\\CachedData",
        purpose="Dados compilados/cache do VS Code.",
        cleanup_level="safe",
        cleanup_note="Seguro; pode ficar mais lento na primeira abertura.",
    ),
    SmartPattern(
        key="pip-cache",
        path_template="%LOCALAPPDATA%\\pip\\Cache",
        purpose="Cache de pacotes Python (pip).",
        cleanup_level="safe",
        cleanup_note="Seguro; futuros installs podem baixar novamente.",
    ),
    SmartPattern(
        key="npm-cache",
        path_template="%LOCALAPPDATA%\\npm-cache",
        purpose="Cache de pacotes npm.",
        cleanup_level="safe",
        cleanup_note="Seguro; npm reconstruira conforme necessario.",
    ),
    SmartPattern(
        key="user-npm-cache",
        path_template="%USERPROFILE%\\.npm",
        purpose="Cache de pacotes npm no perfil do usuario.",
        cleanup_level="safe",
        cleanup_note="Seguro; npm reconstruira conforme necessario.",
    ),
    SmartPattern(
        key="pnpm-store",
        path_template="%USERPROFILE%\\.pnpm-store",
        purpose="Store global de pacotes pnpm.",
        cleanup_level="caution",
        cleanup_note="Pode apagar, mas reinstalacoes/rebuild serao necessarios.",
    ),
    SmartPattern(
        key="gradle-caches",
        path_template="%USERPROFILE%\\.gradle\\caches",
        purpose="Cache de dependencias do Gradle.",
        cleanup_level="caution",
        cleanup_note="Pode apagar; builds futuros baixarao tudo novamente.",
    ),
    SmartPattern(
        key="packages-local-cache",
        path_template="%LOCALAPPDATA%\\Packages\\*\\LocalCache",
        purpose="Caches de apps da Microsoft Store.",
        cleanup_level="caution",
        cleanup_note="Pode limpar por app; alguns apps podem perder dados de cache.",
    ),
    SmartPattern(
        key="drivefs-content-cache",
        path_template="%LOCALAPPDATA%\\Google\\DriveFS\\*\\content_cache",
        purpose="Cache local de arquivos offline do Google Drive.",
        cleanup_level="caution",
        cleanup_note="Contem copias locais de arquivos do Drive. Limpar forca o download novamente ao abrir.",
    ),
]


FOLDER_HINTS = {
    "downloads": (
        "Arquivos baixados manualmente.",
        "Apagar apenas itens conhecidos.",
        "caution",
    ),
    "desktop": (
        "Arquivos salvos na area de trabalho.",
        "Pode limpar movendo para outro local.",
        "caution",
    ),
    "documents": (
        "Documentos pessoais e de apps.",
        "Revise antes de excluir.",
        "caution",
    ),
    "videos": (
        "Videos pessoais e exportacoes.",
        "Pode remover se tiver backup.",
        "caution",
    ),
    "appdata": (
        "Dados e cache de aplicativos.",
        "Limpeza seletiva; nao remover tudo de uma vez.",
        "caution",
    ),
    "temp": (
        "Arquivos temporarios.",
        "Em geral seguro apagar com apps fechados.",
        "safe",
    ),
    "softwaredistribution": (
        "Cache do Windows Update.",
        "Pode limpar; updates podem baixar de novo.",
        "caution",
    ),
    "winsxs": (
        "Loja de componentes do Windows.",
        "Nao apagar manualmente; use DISM/Limpeza de Disco.",
        "avoid",
    ),
    "installer": (
        "Cache de instalacao/desinstalacao MSI.",
        "Evite apagar direto para nao quebrar desinstalacoes.",
        "avoid",
    ),
    "prefetch": (
        "Dados para acelerar abertura de apps.",
        "Nao recomendado apagar periodicamente.",
        "avoid",
    ),
    "system32": (
        "Arquivos criticos do Windows.",
        "Nao apagar manualmente.",
        "avoid",
    ),
}


def expand_path(path_template: str) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(path_template))
    return Path(expanded)


def format_bytes(num_bytes: int) -> str:
    step = 1024.0
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(num_bytes)
    for unit in units:
        if value < step or unit == units[-1]:
            return f"{value:.1f} {unit}"
        value /= step
    return f"{num_bytes} B"


def scan_path(path: Path, max_depth: Optional[int] = None) -> PathStats:
    stats = PathStats()
    if not path.exists():
        return stats

    if path.is_file():
        try:
            stats.size = path.stat().st_size
            stats.files = 1
        except OSError:
            stats.errors += 1
        return stats

    stack: List[Tuple[Path, int]] = [(path, 0)]

    while stack:
        current, depth = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue

                        if entry.is_file(follow_symlinks=False):
                            stats.files += 1
                            stats.size += entry.stat(follow_symlinks=False).st_size
                        elif entry.is_dir(follow_symlinks=False):
                            stats.dirs += 1
                            if max_depth is None or depth < max_depth:
                                stack.append((Path(entry.path), depth + 1))
                    except OSError:
                        stats.errors += 1
        except OSError:
            stats.errors += 1

    return stats


def analyze_watchlist(extra_paths: List[str]) -> List[Tuple[str, Path, str, str, str, PathStats]]:
    results: List[Tuple[str, Path, str, str, str, PathStats]] = []

    for profile in WATCHLIST:
        path = expand_path(profile.path_template)
        if not path.exists():
            continue

        stats = scan_path(path)
        results.append(
            (
                profile.key,
                path,
                profile.cleanup_level,
                profile.purpose,
                profile.cleanup_note,
                stats,
            )
        )

    for raw in extra_paths:
        path = expand_path(raw)
        if not path.exists():
            continue
        stats = scan_path(path)
        results.append(
            (
                f"extra:{raw}",
                path,
                "caution",
                "Pasta extra adicionada manualmente.",
                "Revise o conteudo antes de apagar.",
                stats,
            )
        )

    return sorted(results, key=lambda item: item[5].size, reverse=True)


def discover_smart_rows(
    min_size_mb: int,
    top_n: int,
    known_paths: List[Path],
) -> List[Tuple[str, Path, str, str, str, PathStats]]:
    threshold = max(min_size_mb, 0) * 1024 * 1024
    seen = {str(path).lower() for path in known_paths}
    rows: List[Tuple[str, Path, str, str, str, PathStats]] = []

    for pattern in SMART_PATTERNS:
        expanded = os.path.expandvars(os.path.expanduser(pattern.path_template))
        candidates = globlib.glob(expanded)
        if not candidates:
            candidates = [expanded]

        for raw_path in candidates:
            path = Path(raw_path)
            normalized = str(path).lower()
            if normalized in seen or not path.exists() or not path.is_dir():
                continue

            stats = scan_path(path)
            if stats.size < threshold:
                continue

            seen.add(normalized)
            rows.append(
                (
                    f"smart:{pattern.key}:{path.name}",
                    path,
                    pattern.cleanup_level,
                    pattern.purpose,
                    pattern.cleanup_note,
                    stats,
                )
            )

    rows.sort(key=lambda item: item[5].size, reverse=True)
    return rows[:top_n]


def top_heavy_children(root: Path, max_depth: int, top_n: int) -> List[Tuple[Path, PathStats]]:
    if not root.exists() or not root.is_dir():
        return []

    children_stats: List[Tuple[Path, PathStats]] = []
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                child = Path(entry.path)
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_file(follow_symlinks=False):
                        try:
                            size = entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            size = 0
                        children_stats.append((child, PathStats(size=size, files=1)))
                    elif entry.is_dir(follow_symlinks=False):
                        stats = scan_path(child, max_depth=max_depth)
                        children_stats.append((child, stats))
                except OSError:
                    continue
    except OSError:
        return []

    children_stats.sort(key=lambda item: item[1].size, reverse=True)
    return children_stats[:top_n]


def hint_for_path(path: Path) -> Tuple[str, str, str]:
    name = path.name.lower()
    for key, hint in FOLDER_HINTS.items():
        if key == name:
            return hint

    text = str(path).lower()
    for key, hint in FOLDER_HINTS.items():
        if f"\\{key}\\" in text or text.endswith(f"\\{key}"):
            return hint

    return (
        "Pasta detectada como pesada.",
        "Revise o conteudo antes de limpar.",
        "caution",
    )


def print_watchlist_report(
    rows: List[Tuple[str, Path, str, str, str, PathStats]],
    previous_snapshot: Dict[str, int],
) -> None:
    print("\n=== Pastas temporarias e caches monitoradas ===")
    if not rows:
        print("Nenhuma pasta monitorada encontrada.")
        return

    for key, path, level, purpose, note, stats in rows:
        old = previous_snapshot.get(key)
        delta_text = ""
        if old is not None:
            delta = stats.size - old
            signal = "+" if delta >= 0 else "-"
            delta_text = f" | delta: {signal}{format_bytes(abs(delta))}"

        print(f"\n[{key}] {path}")
        print(
            f"  tamanho: {format_bytes(stats.size)} | arquivos: {stats.files} | pastas: {stats.dirs} | erros: {stats.errors}{delta_text}"
        )
        print(f"  nivel: {level}")
        print(f"  uso: {purpose}")
        print(f"  limpeza: {note}")


def print_heavy_report(title: str, roots: List[str], max_depth: int, top_n: int) -> None:
    print(f"\n=== {title} ===")
    found = False

    for root_template in roots:
        root = expand_path(root_template)
        if not root.exists():
            continue

        heavy = top_heavy_children(root, max_depth=max_depth, top_n=top_n)
        if not heavy:
            continue

        found = True
        print(f"\nRaiz: {root}")
        for child, stats in heavy:
            purpose, advice, level = hint_for_path(child)
            print(
                f"  - {child.name} | {format_bytes(stats.size)} | arquivos: {stats.files} | pastas: {stats.dirs} | nivel: {level}"
            )
            print(f"    uso: {purpose}")
            print(f"    limpeza: {advice}")

    if not found:
        print("Sem dados para mostrar nesta secao.")


def load_snapshot(snapshot_file: Path) -> Dict[str, int]:
    if not snapshot_file.exists():
        return {}
    try:
        data = json.loads(snapshot_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}

    sizes = data.get("sizes", {})
    if not isinstance(sizes, dict):
        return {}

    cleaned: Dict[str, int] = {}
    for key, value in sizes.items():
        if isinstance(key, str) and isinstance(value, int):
            cleaned[key] = value
    return cleaned


def save_snapshot(snapshot_file: Path, rows: List[Tuple[str, Path, str, str, str, PathStats]]) -> None:
    payload = {
        "timestamp": int(time.time()),
        "sizes": {key: stats.size for key, _, _, _, _, stats in rows},
    }
    snapshot_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def profile_by_key() -> Dict[str, FolderProfile]:
    return {profile.key: profile for profile in WATCHLIST}


def ask_confirmation(message: str) -> bool:
    value = input(f"{message} [s/N]: ").strip().lower()
    return value in {"s", "sim", "y", "yes"}


def clear_directory_contents(path: Path) -> Tuple[int, int]:
    before = scan_path(path).size
    errors = 0

    try:
        with os.scandir(path) as entries:
            for entry in entries:
                target = Path(entry.path)
                try:
                    if entry.is_symlink() or entry.is_file(follow_symlinks=False):
                        target.unlink(missing_ok=True)
                    elif entry.is_dir(follow_symlinks=False):
                        shutil.rmtree(target, ignore_errors=False)
                except OSError:
                    errors += 1
    except OSError:
        errors += 1

    after = scan_path(path).size
    freed = max(before - after, 0)
    return freed, errors


def run_scan(args: argparse.Namespace) -> int:
    snapshot_file = Path(__file__).resolve().with_name(".monitor_snapshot.json")
    previous = {} if args.no_snapshot else load_snapshot(snapshot_file)

    rows = analyze_watchlist(extra_paths=args.extra)
    print_watchlist_report(rows, previous_snapshot=previous)

    if args.smart:
        known = [item[1] for item in rows]
        smart_rows = discover_smart_rows(
            min_size_mb=args.smart_min_mb,
            top_n=args.smart_top,
            known_paths=known,
        )
        print("\n=== Camada inteligente: locais extras potencialmente limpaveis ===")
        if not smart_rows:
            print("Nenhum local adicional acima do limite foi encontrado.")
        else:
            for key, path, level, purpose, note, stats in smart_rows:
                print(f"\n[{key}] {path}")
                print(
                    f"  tamanho: {format_bytes(stats.size)} | arquivos: {stats.files} | pastas: {stats.dirs} | erros: {stats.errors}"
                )
                print(f"  nivel: {level}")
                print(f"  uso: {purpose}")
                print(f"  limpeza: {note}")

    print_heavy_report(
        title="Pastas pesadas no espaco do usuario",
        roots=USER_HEAVY_ROOTS,
        max_depth=args.root_depth,
        top_n=args.top,
    )
    print_heavy_report(
        title="Pastas pesadas no espaco do sistema",
        roots=SYSTEM_HEAVY_ROOTS,
        max_depth=args.root_depth,
        top_n=args.top,
    )

    if not args.no_snapshot:
        try:
            save_snapshot(snapshot_file, rows)
            print(f"\nSnapshot salvo em: {snapshot_file}")
        except OSError as exc:
            print(f"\nFalha ao salvar snapshot: {exc}")
    return 0


def resolve_target(token: str) -> Tuple[Path, str, str]:
    profiles = profile_by_key()
    if token in profiles:
        profile = profiles[token]
        return expand_path(profile.path_template), profile.cleanup_level, token

    path = expand_path(token)
    return path, "caution", token


def run_clean(args: argparse.Namespace) -> int:
    any_action = False

    for token in args.targets:
        path, level, source = resolve_target(token)
        if not path.exists() or not path.is_dir():
            print(f"Ignorando '{source}': caminho inexistente ou nao e pasta ({path}).")
            continue

        if level == "avoid" and not args.force:
            print(
                f"Ignorando '{source}': nivel 'avoid'. Use --force se realmente quiser limpar {path}."
            )
            continue

        if not args.yes:
            if level == "caution" and not ask_confirmation(
                f"Limpeza com cuidado em {path}. Continuar"
            ):
                print(f"Pulando {path}")
                continue
            if level == "safe" and not ask_confirmation(f"Limpar conteudo de {path}"):
                print(f"Pulando {path}")
                continue

        any_action = True

        if args.dry_run:
            size = scan_path(path).size
            print(f"[dry-run] {path} | espaco potencial: {format_bytes(size)}")
            continue

        freed, errors = clear_directory_contents(path)
        print(f"Limpeza concluida: {path}")
        print(f"  espaco liberado: {format_bytes(freed)} | erros: {errors}")

    if not any_action:
        print("Nenhuma limpeza executada.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Monitora pastas temporarias, destaca pastas pesadas e explica se pode limpar."
        )
    )
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Executa varredura completa")
    scan.add_argument("--top", type=int, default=6, help="Quantidade de itens pesados por raiz")
    scan.add_argument(
        "--root-depth",
        type=int,
        default=3,
        help="Profundidade maxima ao medir subpastas pesadas",
    )
    scan.add_argument(
        "--extra",
        action="append",
        default=[],
        help="Pasta extra para monitorar (aceita variaveis, ex: %USERPROFILE%\\Videos)",
    )
    scan.add_argument(
        "--no-snapshot",
        action="store_true",
        help="Nao salvar nem comparar com leitura anterior",
    )
    scan.add_argument(
        "--smart",
        action="store_true",
        help="Ativa descoberta inteligente de novos locais limpaveis",
    )
    scan.add_argument(
        "--smart-min-mb",
        type=int,
        default=200,
        help="Tamanho minimo em MB para sugerir local inteligente",
    )
    scan.add_argument(
        "--smart-top",
        type=int,
        default=15,
        help="Limite de sugestoes da camada inteligente",
    )
    scan.set_defaults(func=run_scan)

    clean = sub.add_parser("clean", help="Limpa conteudo de pastas monitoradas")
    clean.add_argument(
        "targets",
        nargs="+",
        help="Keys da watchlist (ex: temp-user) ou caminhos de pasta",
    )
    clean.add_argument("--yes", action="store_true", help="Nao pedir confirmacao")
    clean.add_argument("--force", action="store_true", help="Permite limpar itens 'avoid'")
    clean.add_argument("--dry-run", action="store_true", help="Mostra espaco potencial sem apagar")
    clean.set_defaults(func=run_clean)

    list_targets = sub.add_parser("targets", help="Lista alvos pre-configurados")
    list_targets.set_defaults(func=run_list_targets)

    return parser


def run_list_targets(_: argparse.Namespace) -> int:
    print("\nAlvos pre-configurados:")
    for profile in WATCHLIST:
        print(f"- {profile.key}")
        print(f"  caminho: {expand_path(profile.path_template)}")
        print(f"  nivel: {profile.cleanup_level}")
        print(f"  uso: {profile.purpose}")
        print(f"  limpeza: {profile.cleanup_note}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        args = parser.parse_args(["scan"])

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
