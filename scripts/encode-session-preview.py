"""Offline browser-evidence conversion only; no product, host or key access."""
import argparse,hashlib,json,subprocess
from pathlib import Path
from PIL import Image

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ffmpeg',required=True)
    parser.add_argument('--source',required=True)
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    source=Path(args.source).resolve(strict=True)
    output=Path(args.output).absolute()
    if not source.is_file() or output.exists() or output.suffix.lower()!='.gif': raise RuntimeError('fresh GIF output and regular source required')
    frames=output.parent/(output.stem+'-frames')
    frames.mkdir()
    # The installed offline Playwright ffmpeg can decode VP8 and encode PNG;
    # Pillow provides bounded GIF palette encoding without a new download.
    # Startup frames may be blank before Chromium paints the authenticated page.
    # Decode at most one minute, then remove only that blank prefix and retain
    # at most 25 seconds of the actual rendered replay.
    command=[args.ffmpeg,'-hide_banner','-nostdin','-i',str(source),'-r','5','-t','60','-frames:v','300',str(frames/'frame-%04d.png')]
    result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    (output.parent/'preview-conversion.stdout.txt').write_bytes(result.stdout)
    (output.parent/'preview-conversion.stderr.txt').write_bytes(result.stderr)
    if result.returncode: raise RuntimeError('offline preview frame extraction failed')
    files=sorted(frames.glob('frame-*.png'))
    if not files or len(files)>300: raise RuntimeError('invalid bounded preview frame count')
    blank_prefix=0
    for path in files:
        with Image.open(path) as image:
            extrema=image.convert('RGB').getextrema()
            if any(high-low>8 for low,high in extrema): break
            blank_prefix+=1
    files=files[blank_prefix:blank_prefix+125]
    if len(files)<2: raise RuntimeError('browser preview has no nonblank replay sequence')
    # A palette from an initial blank frame would silently erase later colors.
    # Sample the actual sequence, rather than approximating it with one frame.
    montage=Image.new('RGB',(256*4,160*4))
    for index in range(16):
        with Image.open(files[min(len(files)-1,index*(len(files)-1)//15)]) as image:
            montage.paste(image.convert('RGB').resize((256,160)),(index%4*256,index//4*160))
    palette=montage.quantize(colors=192)
    images=[]
    for path in files:
        with Image.open(path) as image:
            rgb=image.convert('RGB')
            if rgb.width > 1280: rgb=rgb.resize((1280,round(rgb.height*1280/rgb.width)))
            images.append(rgb.quantize(palette=palette,dither=Image.Dither.NONE))
    images[0].save(output,format='GIF',save_all=True,append_images=images[1:],duration=200,loop=0,optimize=True,disposal=2)
    duration=0
    max_frame_colors=0
    with Image.open(output) as image:
        count=image.n_frames
        for index in range(count):
            image.seek(index); duration+=image.info.get('duration',0)
            colors=image.convert('RGB').getcolors(maxcolors=257)
            max_frame_colors=max(max_frame_colors,len(colors) if colors is not None else 257)
    if duration>30000 or not duration or count<2 or max_frame_colors<8: raise RuntimeError('preview is blank/static or violates 30-second limit')
    report={'schema':'session-local-preview-conversion-v1','exit_code':0,'file':output.name,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'bytes':output.stat().st_size,'duration_ms':duration,'frames':count,'max_frame_colors':max_frame_colors,'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'source_is_local_browser_video':True,'blank_prefix_frames_removed':blank_prefix,'network_access':False}
    (output.parent/'preview-conversion.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report))

if __name__=='__main__': main()
