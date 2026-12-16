import { toBufferBytes } from "../../crypto/index.ts";
import { formatFileSize, isAllowedImageType } from "./fileSharing.ts";

export interface SessionFileAttachment {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  bytes: Uint8Array;
  previewUrl?: string;
}

export interface FileMessageCardProps {
  file: SessionFileAttachment;
}

export function FileMessageCard({ file }: FileMessageCardProps) {
  const showPreview =
    Boolean(file.previewUrl) &&
    isAllowedImageType(file.fileName, file.mimeType);

  function handleDownload(): void {
    const blob = new Blob([toBufferBytes(file.bytes)], {
      type: file.mimeType,
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = file.fileName;
    link.rel = "noopener";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    globalThis.setTimeout(() => {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  return (
    <div className="file-message-card">
      {showPreview && (
        <div className="file-preview-wrap">
          <img
            src={file.previewUrl}
            alt={file.fileName}
            className="file-preview-image"
          />
        </div>
      )}
      <div className="file-card-info">
        <div className="file-card-name">{file.fileName}</div>
        <div className="file-card-meta">
          <span>{formatFileSize(file.sizeBytes)}</span>
          <span className="file-card-hash" title={file.sha256}>
            {`SHA-256: ${file.sha256.slice(0, 16)}`}
          </span>
          <span className="file-session-badge">session only</span>
        </div>
      </div>
      <div className="file-card-actions">
        <button
          type="button"
          className="btn-secondary btn-compact"
          onClick={handleDownload}
        >
          Download
        </button>
      </div>
    </div>
  );
}
