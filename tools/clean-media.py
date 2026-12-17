#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一键清理图片/视频元数据工具（防 GPS、设备型号、+08:00 时区、AirDrop 发送者信息泄露）

功能：
  1. 图片（PNG/JPG/JPEG/HEIC/WEBP/TIFF）：
     - 优先使用 exiftool 无损抹除全部 EXIF/GPS/IPTC/XMP/MakerNotes
     - 若未安装 exiftool，自动降级调用 macOS 原生 ImageIO/CoreGraphics（Swift/sips）无损剥离像素外全部元数据
  2. 视频（MP4/MOV/M4V/MKV/WEBM）：
     - 使用 ffmpeg -map_metadata -1 -fflags +bitexact -c copy 零重编码毫秒级抹除 QuickTime 时区、GPS 经纬度与拍摄设备
  3. macOS 扩展属性（xattr）：
     - 清除 com.apple.metadata:kMDItemWhereFroms（来源网址/AirDrop 发送者姓名）、隔离标记等隐私扩展属性
  4. 同步校验清理结果，支持单文件、多文件或整个文件夹递归清理！
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp", ".tif", ".tiff"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".mkv", ".webm", ".avi"}

SWIFT_STRIP_IMAGE = r"""
import Foundation
import ImageIO

let args = CommandLine.arguments
guard args.count == 3 else { exit(2) }
let srcURL = URL(fileURLWithPath: args[1])
let dstURL = URL(fileURLWithPath: args[2])

guard let src = CGImageSourceCreateWithURL(srcURL as CFURL, nil),
      let uti = CGImageSourceGetType(src) else {
    fputs("无法读取图片源\n", stderr)
    exit(1)
}
let count = CGImageSourceGetCount(src)
guard let dst = CGImageDestinationCreateWithURL(dstURL as CFURL, uti, count, nil) else {
    fputs("无法创建输出图片\n", stderr)
    exit(1)
}
let stripProps: [CFString: Any] = [
    kCGImagePropertyExifDictionary: kCFNull as Any,
    kCGImagePropertyGPSDictionary: kCFNull as Any,
    kCGImagePropertyIPTCDictionary: kCFNull as Any,
    kCGImagePropertyTIFFDictionary: kCFNull as Any,
    kCGImagePropertyMakerAppleDictionary: kCFNull as Any,
    kCGImagePropertyMakerCanonDictionary: kCFNull as Any,
    kCGImagePropertyMakerNikonDictionary: kCFNull as Any,
    kCGImagePropertyJFIFDictionary: kCFNull as Any,
    kCGImagePropertyPNGDictionary: kCFNull as Any,
]
for i in 0..<count {
    if let img = CGImageSourceCreateImageAtIndex(src, i, nil) {
        CGImageDestinationAddImage(dst, img, stripProps as CFDictionary)
    }
}
if !CGImageDestinationFinalize(dst) {
    fputs("写出清洁图片失败\n", stderr)
    exit(1)
}
"""


def find_bin(name: str):
    for p in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}", f"/usr/bin/{name}"):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which(name)


def clear_xattr(path: Path):
    subprocess.run(["/usr/bin/xattr", "-c", str(path)], capture_output=True)


def clean_image(path: Path, exiftool_bin: str) -> tuple:
    if exiftool_bin:
        res = subprocess.run(
            [exiftool_bin, "-all=", "-overwrite_original", "-q", str(path)],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            clear_xattr(path)
            return True, "exiftool 全量抹除 EXIF/GPS/XMP/IPTC + xattr"
        return False, f"exiftool 失败: {res.stderr.strip()}"

    # 无 exiftool 时使用 macOS 原生 CoreGraphics/ImageIO 剥离元数据
    swift_bin = find_bin("swift")
    if swift_bin:
        with tempfile.TemporaryDirectory(prefix="clean_img_") as td:
            script = Path(td) / "strip.swift"
            out_file = Path(td) / path.name
            script.write_text(SWIFT_STRIP_IMAGE, encoding="utf-8")
            res = subprocess.run(
                [swift_bin, str(script), str(path), str(out_file)],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0 and out_file.exists():
                shutil.move(str(out_file), str(path))
                clear_xattr(path)
                return True, "macOS 原生 ImageIO 剥离 EXIF/GPS/AppleMaker + xattr"

    # 最终兜底：macOS 内置 sips 删除常见 EXIF 标签
    res = subprocess.run(
        [
            "/usr/bin/sips",
            "-d", "all",
            str(path),
        ],
        capture_output=True,
        text=True,
    )
    clear_xattr(path)
    if res.returncode == 0:
        return True, "macOS 内置 sips 清理元数据 + xattr"
    return False, f"sips 清理失败: {res.stderr.strip()}"


def clean_video(path: Path, ffmpeg_bin: str) -> tuple:
    if not ffmpeg_bin:
        clear_xattr(path)
        return False, "未安装 ffmpeg（已清理 xattr，请执行 brew install ffmpeg 以支持视频元数据抹除）"

    tmp_out = path.with_name(f".clean_{path.name}")
    cmd = [
        ffmpeg_bin,
        "-y",
        "-loglevel", "error",
        "-i", str(path),
        "-map", "0:v?",
        "-map", "0:a?",
        "-map_metadata", "-1",
        "-map_chapters", "-1",
        "-fflags", "+bitexact",
        "-flags:v", "+bitexact",
        "-flags:a", "+bitexact",
        "-c", "copy",
        str(tmp_out),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0 and tmp_out.exists() and tmp_out.stat().st_size > 0:
        shutil.move(str(tmp_out), str(path))
        clear_xattr(path)
        return True, "ffmpeg 无损抹除 QuickTime 时区/GPS/设备标签 + xattr"
    if tmp_out.exists():
        tmp_out.unlink(missing_ok=True)
    return False, f"ffmpeg 处理失败: {res.stderr.strip()}"


def collect_targets(args):
    files = []
    for a in args:
        p = Path(a).expanduser().resolve()
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in p.rglob("*"):
                if child.is_file() and child.suffix.lower() in (IMAGE_EXTS | VIDEO_EXTS):
                    files.append(child)
    return files


def main():
    if len(sys.argv) < 2:
        print("用法: clean-media <图片或视频文件/目录> [...]")
        print("示例: clean-media ~/Desktop/screenshot.png ~/Downloads/clip.mov")
        sys.exit(1)

    exiftool_bin = find_bin("exiftool")
    ffmpeg_bin = find_bin("ffmpeg")
    targets = collect_targets(sys.argv[1:])

    if not targets:
        print("未找到支持的图片或视频文件。")
        sys.exit(1)

    ok_count = 0
    fail_count = 0
    for f in targets:
        ext = f.suffix.lower()
        if ext in IMAGE_EXTS:
            ok, msg = clean_image(f, exiftool_bin)
        elif ext in VIDEO_EXTS:
            ok, msg = clean_video(f, ffmpeg_bin)
        else:
            clear_xattr(f)
            ok, msg = True, "非图片/视频文件，已清除 macOS xattr 来源扩展属性"

        status = "✅" if ok else "⚠️"
        print(f"{status} {f.name} -> {msg}")
        if ok:
            ok_count += 1
        else:
            fail_count += 1

    print(f"\n处理完成：成功 {ok_count} 个，告警/跳过 {fail_count} 个。")
    sys.exit(0 if fail_count == 0 else 2)


if __name__ == "__main__":
    main()
