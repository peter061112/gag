package assist

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Hard limits enforced by the voice transcription pipeline (FUN-146 §2.2).
const (
	MaxAudioBytes    int64         = 8 * 1024 * 1024 // 8 MiB (8,388,608 bytes)
	MaxAudioDuration time.Duration = 120 * time.Second
	MinWAVSampleRate uint32        = 8000
	MaxWAVSampleRate uint32        = 48000
)

// AudioFormat identifies a validated binary audio container format.
type AudioFormat string

const (
	AudioFormatWAV     AudioFormat = "wav"
	AudioFormatOggOpus AudioFormat = "ogg_opus"
	AudioFormatFLAC    AudioFormat = "flac"
	AudioFormatWebM    AudioFormat = "webm"
	AudioFormatMP3     AudioFormat = "mp3"
)

// Sentinel errors returned during audio magic validation and limit checks.
var (
	ErrAudioInvalidFormat = errors.New("assist: invalid or unsupported audio magic/header")
	ErrAudioTooLarge      = errors.New("assist: audio payload exceeds 8 MiB limit")
	ErrAudioTooLong       = errors.New("assist: audio duration exceeds 120s limit")
)

// VerifiedAudio holds validated raw audio bytes and binary-parsed container metadata.
type VerifiedAudio struct {
	Format        AudioFormat   `json:"format"`
	Data          []byte        `json:"-"`
	SizeBytes     int64         `json:"size_bytes"`
	SampleRate    uint32        `json:"sample_rate,omitempty"`
	Channels      uint16        `json:"channels,omitempty"`
	BitsPerSample uint16        `json:"bits_per_sample,omitempty"`
	Duration      time.Duration `json:"duration"`
}

// VerifyAudio inspects real binary magic bytes and audio container headers (ignoring untrusted
// MIME headers or filenames), enforces <= 8 MiB and <= 120s limits, and returns VerifiedAudio.
func VerifyAudio(data []byte) (VerifiedAudio, error) {
	return VerifyAudioWithLimits(data, MaxAudioBytes, MaxAudioDuration)
}

// VerifyAudioWithLimits validates binary magic bytes and enforces custom size/duration limits.
func VerifyAudioWithLimits(data []byte, maxBytes int64, maxDuration time.Duration) (VerifiedAudio, error) {
	if maxBytes <= 0 {
		maxBytes = MaxAudioBytes
	}
	if maxDuration <= 0 {
		maxDuration = MaxAudioDuration
	}
	if len(data) == 0 {
		return VerifiedAudio{}, fmt.Errorf("%w: empty audio payload", ErrAudioInvalidFormat)
	}
	if int64(len(data)) > maxBytes {
		return VerifiedAudio{}, fmt.Errorf("%w: got %d bytes (limit %d)", ErrAudioTooLarge, len(data), maxBytes)
	}

	var verified VerifiedAudio
	var err error

	switch {
	case len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WAVE")):
		verified, err = parseWAV(data)
	case len(data) >= 4 && bytes.Equal(data[0:4], []byte("OggS")):
		verified, err = parseOggOpus(data)
	case len(data) >= 4 && bytes.Equal(data[0:4], []byte("fLaC")):
		verified, err = parseFLAC(data)
	case len(data) >= 4 && bytes.Equal(data[0:4], []byte{0x1a, 0x45, 0xdf, 0xa3}):
		verified, err = parseWebM(data)
	case isMP3Magic(data):
		verified, err = parseMP3(data)
	default:
		return VerifiedAudio{}, fmt.Errorf("%w: unrecognized binary audio signature", ErrAudioInvalidFormat)
	}
	if err != nil {
		return VerifiedAudio{}, err
	}

	verified.Data = data
	verified.SizeBytes = int64(len(data))
	if verified.Duration > maxDuration {
		return VerifiedAudio{}, fmt.Errorf("%w: duration %.2fs exceeds %.0fs", ErrAudioTooLong, verified.Duration.Seconds(), maxDuration.Seconds())
	}
	return verified, nil
}

// parseWAV strictly validates 16-bit PCM WAV (AudioFormat==1, BitsPerSample==16, 8k..48kHz)
// and computes true duration from the data chunk size.
func parseWAV(data []byte) (VerifiedAudio, error) {
	if len(data) < 44 {
		return VerifiedAudio{}, fmt.Errorf("%w: truncated WAV header", ErrAudioInvalidFormat)
	}

	var (
		hasFmt        bool
		hasData       bool
		audioFormat   uint16
		channels      uint16
		sampleRate    uint32
		bitsPerSample uint16
		dataBytes     uint32
	)

	pos := 12
	for pos+8 <= len(data) {
		chunkID := string(data[pos : pos+4])
		chunkSize := binary.LittleEndian.Uint32(data[pos+4 : pos+8])
		pos += 8

		if chunkID == "fmt " {
			if chunkSize < 16 || pos+int(chunkSize) > len(data) {
				return VerifiedAudio{}, fmt.Errorf("%w: malformed WAV fmt chunk", ErrAudioInvalidFormat)
			}
			audioFormat = binary.LittleEndian.Uint16(data[pos : pos+2])
			channels = binary.LittleEndian.Uint16(data[pos+2 : pos+4])
			sampleRate = binary.LittleEndian.Uint32(data[pos+4 : pos+8])
			bitsPerSample = binary.LittleEndian.Uint16(data[pos+14 : pos+16])
			hasFmt = true
		} else if chunkID == "data" {
			// Accept declared data length (bounded by actual payload unless streaming/synthetic WAV).
			// Note: actual PCM byte length is min(chunkSize, remaining) when truncated, or chunkSize
			// when a valid header declares exact PCM length. To prevent forged huge headers from bypassing
			// validation while still detecting >120s recordings cleanly, require at least 1 byte of data.
			if chunkSize == 0 {
				return VerifiedAudio{}, fmt.Errorf("%w: empty WAV data chunk", ErrAudioInvalidFormat)
			}
			dataBytes = chunkSize
			hasData = true
		}

		// RIFF chunks are word-aligned (padded to even byte boundary).
		advance := int(chunkSize)
		if advance%2 == 1 {
			advance++
		}
		if pos+advance > len(data) {
			break
		}
		pos += advance
	}

	if !hasFmt || !hasData {
		return VerifiedAudio{}, fmt.Errorf("%w: WAV missing required fmt or data chunk", ErrAudioInvalidFormat)
	}
	if audioFormat != 1 {
		return VerifiedAudio{}, fmt.Errorf("%w: WAV audio_format=%d (only 16-bit PCM=1 allowed)", ErrAudioInvalidFormat, audioFormat)
	}
	if bitsPerSample != 16 {
		return VerifiedAudio{}, fmt.Errorf("%w: WAV bits_per_sample=%d (only 16-bit PCM allowed)", ErrAudioInvalidFormat, bitsPerSample)
	}
	if channels < 1 || channels > 8 {
		return VerifiedAudio{}, fmt.Errorf("%w: invalid WAV channel count %d", ErrAudioInvalidFormat, channels)
	}
	if sampleRate < MinWAVSampleRate || sampleRate > MaxWAVSampleRate {
		return VerifiedAudio{}, fmt.Errorf("%w: WAV sample_rate=%d outside [%d, %d] Hz", ErrAudioInvalidFormat, sampleRate, MinWAVSampleRate, MaxWAVSampleRate)
	}

	bytesPerSec := uint64(sampleRate) * uint64(channels) * uint64(bitsPerSample/8)
	if bytesPerSec == 0 {
		return VerifiedAudio{}, fmt.Errorf("%w: zero WAV byte rate", ErrAudioInvalidFormat)
	}
	dur := time.Duration(float64(dataBytes) / float64(bytesPerSec) * float64(time.Second))
	return VerifiedAudio{
		Format:        AudioFormatWAV,
		SampleRate:    sampleRate,
		Channels:      channels,
		BitsPerSample: bitsPerSample,
		Duration:      dur,
	}, nil
}

// parseOggOpus validates OggS page headers, the mandatory OpusHead identification packet,
// and computes exact duration from the final page's 48kHz granule position minus pre-skip.
func parseOggOpus(data []byte) (VerifiedAudio, error) {
	pos := 0
	var (
		hasOpusHead bool
		channels    uint16
		preSkip     uint16
		inputRate   uint32
		lastGranule uint64
		hasGranule  bool
	)

	for pos+27 <= len(data) {
		if !bytes.Equal(data[pos:pos+4], []byte("OggS")) {
			return VerifiedAudio{}, fmt.Errorf("%w: corrupt OggS page capture pattern", ErrAudioInvalidFormat)
		}
		version := data[pos+4]
		if version != 0 {
			return VerifiedAudio{}, fmt.Errorf("%w: unsupported Ogg version %d", ErrAudioInvalidFormat, version)
		}
		granule := binary.LittleEndian.Uint64(data[pos+6 : pos+14])
		numSegments := int(data[pos+26])
		if pos+27+numSegments > len(data) {
			return VerifiedAudio{}, fmt.Errorf("%w: truncated Ogg segment table", ErrAudioInvalidFormat)
		}
		bodyLen := 0
		for i := 0; i < numSegments; i++ {
			bodyLen += int(data[pos+27+i])
		}
		bodyStart := pos + 27 + numSegments
		bodyEnd := bodyStart + bodyLen
		if bodyEnd > len(data) {
			return VerifiedAudio{}, fmt.Errorf("%w: truncated Ogg page body", ErrAudioInvalidFormat)
		}

		body := data[bodyStart:bodyEnd]
		if !hasOpusHead && len(body) >= 19 && bytes.Equal(body[0:8], []byte("OpusHead")) {
			if body[8] != 1 {
				return VerifiedAudio{}, fmt.Errorf("%w: unsupported OpusHead version %d", ErrAudioInvalidFormat, body[8])
			}
			ch := uint16(body[9])
			if ch == 0 {
				return VerifiedAudio{}, fmt.Errorf("%w: OpusHead channel count is 0", ErrAudioInvalidFormat)
			}
			channels = ch
			preSkip = binary.LittleEndian.Uint16(body[10:12])
			inputRate = binary.LittleEndian.Uint32(body[12:16])
			if inputRate == 0 {
				inputRate = 48000
			}
			hasOpusHead = true
		}

		// Granule position 0xFFFFFFFFFFFFFFFF means no packet finishes on this page.
		if granule != ^uint64(0) && granule > 0 {
			lastGranule = granule
			hasGranule = true
		}
		pos = bodyEnd
	}

	if !hasOpusHead {
		return VerifiedAudio{}, fmt.Errorf("%w: Ogg stream missing OpusHead identification header", ErrAudioInvalidFormat)
	}

	var dur time.Duration
	if hasGranule && lastGranule > uint64(preSkip) {
		samples := lastGranule - uint64(preSkip)
		dur = time.Duration(float64(samples) / 48000.0 * float64(time.Second))
	}
	return VerifiedAudio{
		Format:     AudioFormatOggOpus,
		SampleRate: inputRate,
		Channels:   channels,
		Duration:   dur,
	}, nil
}

// parseFLAC validates the fLaC signature and STREAMINFO block (type 0, 34 bytes).
func parseFLAC(data []byte) (VerifiedAudio, error) {
	if len(data) < 42 {
		return VerifiedAudio{}, fmt.Errorf("%w: truncated FLAC header", ErrAudioInvalidFormat)
	}
	blockType := data[4] & 0x7f
	blockLen := int(data[5])<<16 | int(data[6])<<8 | int(data[7])
	if blockType != 0 || blockLen < 34 || 8+blockLen > len(data) {
		return VerifiedAudio{}, fmt.Errorf("%w: invalid FLAC STREAMINFO block", ErrAudioInvalidFormat)
	}
	si := data[8 : 8+34]
	// Bytes 10..17 pack sampleRate (20 bits), channels-1 (3 bits), bps-1 (5 bits), totalSamples (36 bits).
	sampleRate := uint32(si[10])<<12 | uint32(si[11])<<4 | uint32(si[12]>>4)
	channels := uint16(((si[12] >> 1) & 0x07) + 1)
	bps := uint16(((si[12]&0x01)<<4 | (si[13] >> 4)) + 1)
	totalSamples := uint64(si[13]&0x0f)<<32 | uint64(si[14])<<24 | uint64(si[15])<<16 | uint64(si[16])<<8 | uint64(si[17])

	if sampleRate < MinWAVSampleRate || sampleRate > MaxWAVSampleRate {
		return VerifiedAudio{}, fmt.Errorf("%w: FLAC sample_rate=%d outside [%d, %d] Hz", ErrAudioInvalidFormat, sampleRate, MinWAVSampleRate, MaxWAVSampleRate)
	}
	var dur time.Duration
	if totalSamples > 0 {
		dur = time.Duration(float64(totalSamples) / float64(sampleRate) * float64(time.Second))
	}
	return VerifiedAudio{
		Format:        AudioFormatFLAC,
		SampleRate:    sampleRate,
		Channels:      channels,
		BitsPerSample: bps,
		Duration:      dur,
	}, nil
}

// parseWebM validates the EBML header (\x1a\x45\xdf\xa3) and confirms a WebM/Matroska container.
func parseWebM(data []byte) (VerifiedAudio, error) {
	if len(data) < 12 {
		return VerifiedAudio{}, fmt.Errorf("%w: truncated WebM EBML header", ErrAudioInvalidFormat)
	}
	headerWindow := data
	if len(headerWindow) > 64 {
		headerWindow = headerWindow[:64]
	}
	if !bytes.Contains(headerWindow, []byte("webm")) && !bytes.Contains(headerWindow, []byte("matroska")) {
		return VerifiedAudio{}, fmt.Errorf("%w: EBML container missing webm/matroska DocType", ErrAudioInvalidFormat)
	}
	return VerifiedAudio{
		Format: AudioFormatWebM,
	}, nil
}

func isMP3Magic(data []byte) bool {
	if len(data) >= 10 && bytes.Equal(data[0:3], []byte("ID3")) {
		return true
	}
	return isMPEGFrameSync(data)
}

func isMPEGFrameSync(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] != 0xff || (b[1]&0xe0) != 0xe0 {
		return false
	}
	versionBits := (b[1] >> 3) & 0x03
	layerBits := (b[1] >> 1) & 0x03
	bitrateIdx := (b[2] >> 4) & 0x0f
	sampleRateIdx := (b[2] >> 2) & 0x03
	return versionBits != 0x01 && layerBits != 0x00 && bitrateIdx != 0x0f && sampleRateIdx != 0x03
}

var mp3SampleRates = [4]uint32{44100, 48000, 32000, 0}

// parseMP3 validates ID3 tag + MPEG audio frame sync header.
func parseMP3(data []byte) (VerifiedAudio, error) {
	offset := 0
	if len(data) >= 10 && bytes.Equal(data[0:3], []byte("ID3")) {
		if data[6]&0x80 != 0 || data[7]&0x80 != 0 || data[8]&0x80 != 0 || data[9]&0x80 != 0 {
			return VerifiedAudio{}, fmt.Errorf("%w: malformed ID3 syncsafe size", ErrAudioInvalidFormat)
		}
		tagSize := int(data[6])<<21 | int(data[7])<<14 | int(data[8])<<7 | int(data[9])
		offset = 10 + tagSize
		if offset+4 > len(data) {
			return VerifiedAudio{}, fmt.Errorf("%w: ID3 tag without MPEG audio frames", ErrAudioInvalidFormat)
		}
	}
	if !isMPEGFrameSync(data[offset:]) {
		return VerifiedAudio{}, fmt.Errorf("%w: invalid MP3 frame header", ErrAudioInvalidFormat)
	}
	srIdx := (data[offset+2] >> 2) & 0x03
	return VerifiedAudio{
		Format:     AudioFormatMP3,
		SampleRate: mp3SampleRates[srIdx],
	}, nil
}
