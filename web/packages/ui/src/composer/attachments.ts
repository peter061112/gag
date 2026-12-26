export interface AttachmentLimits {
  maxFiles: number;
  maxImageBytes: number;
  maxTextBytes: number;
  maxTotalBytes: number;
}

export const DEFAULT_ATTACHMENT_LIMITS: AttachmentLimits = {
  maxFiles: 8,
  maxImageBytes: 10 * 1024 * 1024,
  maxTextBytes: 5 * 1024 * 1024,
  maxTotalBytes: 20 * 1024 * 1024,
};

export interface AttachmentCandidate {
  id?: string;
  name: string;
  claimedMime?: string;
  sizeBytes: number;
  headerBytes: Uint8Array;
}

export interface ValidatedAttachment {
  id: string;
  name: string;
  detectedMime: string;
  sizeBytes: number;
}

export type AttachmentRejectionCode =
  | 'max_files_exceeded'
  | 'max_total_bytes_exceeded'
  | 'max_image_bytes_exceeded'
  | 'max_text_bytes_exceeded'
  | 'magic_bytes_mismatch'
  | 'unsupported_binary';

export interface AttachmentRejection {
  name: string;
  code: AttachmentRejectionCode;
  message: string;
}

function matchesPrefix(bytes: Uint8Array, sig: readonly number[]): boolean {
  if (bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i += 1) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

function isLikelyUtf8Text(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return true;
  const sampleLen = Math.min(bytes.length, 512);
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i += 1) {
    const b = bytes[i]!;
    if (b === 0) {
      return false;
    }
    if (b < 0x09 || (b > 0x0d && b < 0x20)) {
      suspicious += 1;
    }
  }
  return suspicious / sampleLen < 0.05;
}

/**
 * Inspects file header Magic Bytes (PNG, JPEG, GIF, WebP, PDF, or UTF-8 text)
 * to prevent spoofed file extensions/MIME types before any upload request.
 */
export function detectMagicMime(bytes: Uint8Array): string {
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (matchesPrefix(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return 'image/png';
  }
  // JPEG: FF D8 FF
  if (matchesPrefix(bytes, [0xff, 0xd8, 0xff])) {
    return 'image/jpeg';
  }
  // GIF87a / GIF89a
  if (
    matchesPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
    matchesPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  ) {
    return 'image/gif';
  }
  // WebP: RIFF....WEBP
  if (
    bytes.length >= 12 &&
    matchesPrefix(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }
  // PDF: %PDF-
  if (matchesPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return 'application/pdf';
  }
  if (isLikelyUtf8Text(bytes)) {
    return 'text/plain';
  }
  return 'application/octet-stream';
}

const EXTENSION_EXPECTED_MIME: Readonly<Record<string, string>> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.pdf': 'application/pdf',
};

function getFileExtension(name: string): string {
  const dot = name.lastIndexOf('.');
  return dot >= 0 ? name.slice(dot).toLowerCase() : '';
}

export function validateAttachmentBatch(
  candidates: readonly AttachmentCandidate[],
  existing: readonly ValidatedAttachment[] = [],
  limitsOverride?: Partial<AttachmentLimits>,
): { accepted: ValidatedAttachment[]; rejections: AttachmentRejection[] } {
  const limits: AttachmentLimits = {
    ...DEFAULT_ATTACHMENT_LIMITS,
    ...limitsOverride,
  };

  const accepted: ValidatedAttachment[] = [];
  const rejections: AttachmentRejection[] = [];

  let currentCount = existing.length;
  let currentTotalBytes = existing.reduce((sum, f) => sum + f.sizeBytes, 0);

  for (let idx = 0; idx < candidates.length; idx += 1) {
    const file = candidates[idx]!;
    if (currentCount + 1 > limits.maxFiles) {
      rejections.push({
        name: file.name,
        code: 'max_files_exceeded',
        message: `超过附件数量上限（最多 ${limits.maxFiles} 个文件）`,
      });
      continue;
    }

    const detectedMime = detectMagicMime(file.headerBytes);
    const ext = getFileExtension(file.name);
    const expectedByExt = EXTENSION_EXPECTED_MIME[ext];

    if (expectedByExt && detectedMime !== expectedByExt) {
      rejections.push({
        name: file.name,
        code: 'magic_bytes_mismatch',
        message: `文件头魔数校验失败：${file.name} 声明为 ${expectedByExt}，实际检测到 ${detectedMime}`,
      });
      continue;
    }

    if (
      file.claimedMime &&
      file.claimedMime.startsWith('image/') &&
      detectedMime !== file.claimedMime
    ) {
      rejections.push({
        name: file.name,
        code: 'magic_bytes_mismatch',
        message: `剪贴板/文件 MIME 与真实魔数不匹配：${file.name}`,
      });
      continue;
    }

    if (detectedMime === 'application/octet-stream') {
      rejections.push({
        name: file.name,
        code: 'unsupported_binary',
        message: `不支持的二进制附件格式：${file.name}`,
      });
      continue;
    }

    if (detectedMime.startsWith('image/') && file.sizeBytes > limits.maxImageBytes) {
      rejections.push({
        name: file.name,
        code: 'max_image_bytes_exceeded',
        message: `图片体积超限：${file.name}`,
      });
      continue;
    }

    if (detectedMime === 'text/plain' && file.sizeBytes > limits.maxTextBytes) {
      rejections.push({
        name: file.name,
        code: 'max_text_bytes_exceeded',
        message: `文本附件体积超限：${file.name}`,
      });
      continue;
    }

    if (currentTotalBytes + file.sizeBytes > limits.maxTotalBytes) {
      rejections.push({
        name: file.name,
        code: 'max_total_bytes_exceeded',
        message: `总附件体积超过上限（${limits.maxTotalBytes} 字节）`,
      });
      continue;
    }

    currentCount += 1;
    currentTotalBytes += file.sizeBytes;
    accepted.push({
      id: file.id ?? `att_${Date.now()}_${idx}`,
      name: file.name,
      detectedMime,
      sizeBytes: file.sizeBytes,
    });
  }

  return { accepted, rejections };
}
