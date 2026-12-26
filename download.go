// Copyright (c) 2021 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mau.fi/util/retryafter"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waServerSync"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/util/cbcutil"
	"go.mau.fi/whatsmeow/util/hkdfutil"
)

// MediaType represents a type of uploaded file on WhatsApp.
// The value is the key which is used as a part of generating the encryption keys.
type MediaType string

// The known media types
const (
	MediaImage    MediaType = "WhatsApp Image Keys"
	MediaVideo    MediaType = "WhatsApp Video Keys"
	MediaAudio    MediaType = "WhatsApp Audio Keys"
	MediaDocument MediaType = "WhatsApp Document Keys"
	MediaHistory  MediaType = "WhatsApp History Keys"
	MediaAppState MediaType = "WhatsApp App State Keys"

	MediaGroupHistory MediaType = "Group History"

	MediaStickerPack   MediaType = "WhatsApp Sticker Pack Keys"
	MediaLinkThumbnail MediaType = "WhatsApp Link Thumbnail Keys"
)

// DownloadableMessage represents a protobuf message that contains attachment info.
//
// All of the downloadable messages inside a Message struct implement this interface
// (ImageMessage, VideoMessage, AudioMessage, DocumentMessage, StickerMessage).
type DownloadableMessage interface {
	GetDirectPath() string
	GetMediaKey() []byte
	GetFileSHA256() []byte
	GetFileEncSHA256() []byte
}

type MediaTypeable interface {
	GetMediaType() MediaType
}

// DownloadableThumbnail represents a protobuf message that contains a thumbnail attachment.
//
// This is primarily meant for link preview thumbnails in ExtendedTextMessage.
type DownloadableThumbnail interface {
	proto.Message
	GetThumbnailDirectPath() string
	GetThumbnailSHA256() []byte
	GetThumbnailEncSHA256() []byte
	GetMediaKey() []byte
}

// All the message types that are intended to be downloadable
var (
	_ DownloadableMessage   = (*waE2E.ImageMessage)(nil)
	_ DownloadableMessage   = (*waE2E.AudioMessage)(nil)
	_ DownloadableMessage   = (*waE2E.VideoMessage)(nil)
	_ DownloadableMessage   = (*waE2E.DocumentMessage)(nil)
	_ DownloadableMessage   = (*waE2E.StickerMessage)(nil)
	_ DownloadableMessage   = (*waE2E.StickerPackMessage)(nil)
	_ DownloadableMessage   = (*waHistorySync.StickerMetadata)(nil)
	_ DownloadableMessage   = (*waE2E.HistorySyncNotification)(nil)
	_ DownloadableMessage   = (*waE2E.MessageHistoryBundle)(nil)
	_ DownloadableMessage   = (*waServerSync.ExternalBlobReference)(nil)
	_ DownloadableThumbnail = (*waE2E.ExtendedTextMessage)(nil)
	_ DownloadableMessage   = (*types.StickerPackItem)(nil)
)

var classToMediaType = map[protoreflect.Name]MediaType{
	"ImageMessage":    MediaImage,
	"AudioMessage":    MediaAudio,
	"VideoMessage":    MediaVideo,
	"DocumentMessage": MediaDocument,
	"StickerMessage":  MediaImage,
	"StickerMetadata": MediaImage,

	"StickerPackMessage":      MediaStickerPack,
	"HistorySyncNotification": MediaHistory,
	"MessageHistoryBundle":    MediaGroupHistory,
	"ExternalBlobReference":   MediaAppState,
}

var classToThumbnailMediaType = map[protoreflect.Name]MediaType{
	"ExtendedTextMessage": MediaLinkThumbnail,
}

var mediaTypeToMMSType = map[MediaType]string{
	MediaImage:    "image",
	MediaAudio:    "audio",
	MediaVideo:    "video",
	MediaDocument: "document",
	MediaHistory:  "md-msg-hist",
	MediaAppState: "md-app-state",

	MediaGroupHistory: "group-history",

	MediaStickerPack:   "sticker-pack",
	MediaLinkThumbnail: "thumbnail-link",
}

// DownloadAny loops through the downloadable parts of the given message and downloads the first non-nil item.
//
// Deprecated: it's recommended to find the specific message type you want to download manually and use the Download method instead.
func (cli *Client) DownloadAny(ctx context.Context, msg *waE2E.Message) (data []byte, err error) {
	if msg == nil {
		return nil, ErrNothingDownloadableFound
	}
	switch {
	case msg.ImageMessage != nil:
		return cli.Download(ctx, msg.ImageMessage)
	case msg.VideoMessage != nil:
		return cli.Download(ctx, msg.VideoMessage)
	case msg.AudioMessage != nil:
		return cli.Download(ctx, msg.AudioMessage)
	case msg.DocumentMessage != nil:
		return cli.Download(ctx, msg.DocumentMessage)
	case msg.StickerMessage != nil:
		return cli.Download(ctx, msg.StickerMessage)
	default:
		return nil, ErrNothingDownloadableFound
	}
}

// DownloadThumbnail downloads a thumbnail from a message.
//
// This is primarily intended for downloading link preview thumbnails, which are in ExtendedTextMessage:
//
//	var msg *waE2E.Message
//	...
//	thumbnailImageBytes, err := cli.DownloadThumbnail(msg.GetExtendedTextMessage())
func (cli *Client) DownloadThumbnail(ctx context.Context, msg DownloadableThumbnail) ([]byte, error) {
	mediaType, ok := classToThumbnailMediaType[msg.ProtoReflect().Descriptor().Name()]
	if !ok {
		return nil, fmt.Errorf("%w '%s'", ErrUnknownMediaType, string(msg.ProtoReflect().Descriptor().Name()))
	} else if len(msg.GetThumbnailDirectPath()) > 0 {
		// PILOT-STATUS FORK (download predicate): keep the mediaKey even without
		// ThumbnailEncSHA256, same reasoning as in Download.
		encSHA256 := msg.GetThumbnailEncSHA256()
		mediaKey := msg.GetMediaKey()
		return cli.DownloadMediaWithPath(
			ctx, msg.GetThumbnailDirectPath(), encSHA256, msg.GetThumbnailSHA256(), mediaKey,
			mediaType, mediaTypeToMMSType[mediaType], false,
		)
	} else {
		return nil, ErrNoURLPresent
	}
}

// GetMediaType returns the MediaType value corresponding to the given protobuf message.
func GetMediaType(msg DownloadableMessage) MediaType {
	switch typedMsg := msg.(type) {
	case *types.StickerPackItem:
		return MediaImage
	case proto.Message:
		return classToMediaType[typedMsg.ProtoReflect().Descriptor().Name()]
	case MediaTypeable:
		return typedMsg.GetMediaType()
	default:
		return ""
	}
}

func (cli *Client) FetchStickerPack(ctx context.Context, packID string) (*types.StickerPack, error) {
	reqURL := fmt.Sprintf("https://static.whatsapp.net/sticker?lottie=1&cat=sticker_pack_data&id=%s&lg=en", url.QueryEscape(packID))
	resp, err := cli.doMediaDownloadRequest(ctx, reqURL)
	if err != nil {
		return nil, err
	}
	var packs []types.StickerPack
	err = json.NewDecoder(resp.Body).Decode(&packs)
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	} else if len(packs) == 0 {
		return nil, fmt.Errorf("no sticker pack found in response")
	}
	return &packs[0], nil
}

// Download downloads the attachment from the given protobuf message.
//
// The attachment is a specific part of a Message protobuf struct, not the message itself, e.g.
//
//	var msg *waE2E.Message
//	...
//	imageData, err := cli.Download(msg.GetImageMessage())
//
// You can also use DownloadAny to download the first non-nil sub-message.
func (cli *Client) Download(ctx context.Context, msg DownloadableMessage) ([]byte, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	mediaType := GetMediaType(msg)
	if mediaType == "" {
		return nil, fmt.Errorf("%w %T", ErrUnknownMediaType, msg)
	}
	if len(msg.GetDirectPath()) == 0 {
		return nil, ErrNoURLPresent
	}
	// PILOT-STATUS FORK (download predicate): upstream (72f22e6/1f6240e) drops the
	// mediaKey here when there is no encSHA256, i.e. treats such media as plain. The
	// fork measured the opposite in production: forwarded media and messages that
	// reference existing media carry a mediaKey and no encSHA256 and ARE encrypted
	// (see downloadPossiblyEncryptedMediaWithRetries). Plain channel media with a
	// mediaKey is handled in downloadAndDecrypt by the fileSHA256-proven fallback.
	// Keep the mediaKey; see download_entrypoint_test.go.
	encSHA256 := msg.GetFileEncSHA256()
	mediaKey := msg.GetMediaKey()
	return cli.DownloadMediaWithPath(
		ctx, msg.GetDirectPath(), encSHA256, msg.GetFileSHA256(), mediaKey,
		mediaType, mediaTypeToMMSType[mediaType], false,
	)
}

func (cli *Client) DownloadFB(
	ctx context.Context,
	transport *waMediaTransport.WAMediaTransport_Integral,
	mediaType MediaType,
) ([]byte, error) {
	return cli.DownloadMediaWithPath(
		ctx, transport.GetDirectPath(), transport.GetFileEncSHA256(), transport.GetFileSHA256(), transport.GetMediaKey(),
		mediaType, mediaTypeToMMSType[mediaType], false,
	)
}

func (cli *Client) DownloadMediaWithOnlyPath(ctx context.Context, directPath string) ([]byte, error) {
	return cli.DownloadMediaWithPath(ctx, directPath, nil, nil, nil, "", "", true)
}

// DownloadMediaWithPath downloads an attachment by manually specifying the path and encryption details.
func (cli *Client) DownloadMediaWithPath(
	ctx context.Context,
	directPath string,
	encFileHash, fileHash, mediaKey []byte,
	mediaType MediaType,
	mmsType string,
	allowNoHash bool,
) (data []byte, err error) {
	if !allowNoHash && fileHash == nil {
		fileHash = make([]byte, 32)
	}
	if !strings.HasPrefix(directPath, "/") {
		return nil, fmt.Errorf("media download path does not start with slash: %s", directPath)
	}
	var mediaConn *MediaConn
	mediaConn, err = cli.refreshMediaConn(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh media connections: %w", err)
	}
	if len(mmsType) == 0 {
		mmsType = mediaTypeToMMSType[mediaType]
	}
	for i, host := range mediaConn.Hosts {
		// TODO omit hash for unencrypted media?
		mediaURL := fmt.Sprintf("https://%s%s&hash=%s&mms-type=%s&__wa-mms=", host.Hostname, directPath, base64.URLEncoding.EncodeToString(encFileHash), mmsType)
		data, err = cli.downloadAndDecrypt(ctx, mediaURL, mediaKey, mediaType, encFileHash, fileHash)
		if err == nil ||
			errors.Is(err, ErrInvalidMediaSHA256) ||
			errors.Is(err, ErrInvalidMediaEncSHA256) ||
			errors.Is(err, ErrInvalidMediaHMAC) ||
			errors.Is(err, ErrMediaDownloadFailedWith403) ||
			errors.Is(err, ErrMediaDownloadFailedWith404) ||
			errors.Is(err, ErrMediaDownloadFailedWith410) ||
			errors.Is(err, context.Canceled) {
			return
		} else if i >= len(mediaConn.Hosts)-1 {
			return nil, fmt.Errorf("failed to download media from last host: %w", err)
		}
		cli.Log.Warnf("Failed to download media: %s, trying with next host...", err)
	}
	return
}

func (cli *Client) downloadAndDecrypt(
	ctx context.Context,
	url string,
	mediaKey []byte,
	appInfo MediaType,
	fileEncSHA256,
	fileSHA256 []byte,
) (data []byte, err error) {
	iv, cipherKey, macKey, _ := getMediaKeys(mediaKey, appInfo)
	var ciphertext, mac []byte
	// ⛔ `mediaKey != nil` E O PREDICADO, NAO `fileEncSHA256 != nil`. Ver o helper abaixo.
	if ciphertext, mac, err = cli.downloadPossiblyEncryptedMediaWithRetries(ctx, url, mediaKey != nil, fileEncSHA256); err != nil {

	} else if mediaKey == nil {
		// ⛔ SEM CHAVE NAO HA DECIFRA POSSIVEL, e a condicao era tripla de mais.
		//
		// Ate 2026-09-07 este escape exigia tambem `fileEncSHA256 == nil && mac == nil`.
		// Resultado: uma mensagem SEM `mediaKey` mas COM `fileEncSHA256` nao escapava por
		// aqui — caia no `validateMedia` abaixo, que derivava um `macKey` de uma chave
		// NULA via `getMediaKeys(nil, ...)` e comparava contra ele. Falhava sempre, com o
		// mesmo `ErrInvalidMediaHMAC` do outro defeito, o que tornava os dois
		// indistinguiveis no log.
		//
		// `mediaKey == nil` sozinho e a condicao certa: sem chave, os bytes so podem ser
		// claros, haja ou nao hash de integridade. As outras duas eram consequencia,
		// nao requisito.
		// Unencrypted media, just check the hash and return
		data = ciphertext
		if fileSHA256 != nil && (len(fileSHA256) != 32 || sha256.Sum256(data) != *(*[32]byte)(fileSHA256)) {
			err = ErrInvalidUnencryptedMediaSHA256
		}
	} else if err = validateMedia(iv, ciphertext, macKey, mac); err != nil {
		// ⛔ CHANNEL (newsletter) media travels IN CLEAR, but a forward of it can still
		// carry a `mediaKey` (and no `fileEncSHA256`). The `mediaKey != nil` predicate
		// above (ce44a46) then splits the last 10 bytes off as a MAC that does not exist,
		// and the HMAC fails on every host. Measured 05/11/2026: 140 of 146 media losses
		// of one number in 7 days, all forwarded channel media, keyShape = mediaKey 44,
		// fileEncSHA256 absent, fileSHA256 present, forwardedNewsletterMessageInfo present.
		//
		// Only here, and only when the PLAINTEXT hash proves it: the whole blob (ciphertext
		// plus the 10 bytes taken as MAC) must hash to `fileSHA256`. A blob that is really
		// encrypted can never match the hash of its own plaintext, so this cannot hand back
		// ciphertext as media, and integrity stays verified — by fileSHA256 instead of HMAC.
		if errors.Is(err, ErrInvalidMediaHMAC) && fileEncSHA256 == nil && len(fileSHA256) == 32 {
			whole := make([]byte, 0, len(ciphertext)+len(mac))
			whole = append(append(whole, ciphertext...), mac...)
			if sha256.Sum256(whole) == *(*[32]byte)(fileSHA256) {
				data, err = whole, nil
			}
		}
	} else if data, err = cbcutil.Decrypt(cipherKey, iv, ciphertext); err != nil {
		err = fmt.Errorf("failed to decrypt file: %w", err)
	} else if len(fileSHA256) != 32 || sha256.Sum256(data) != *(*[32]byte)(fileSHA256) {
		err = ErrInvalidMediaSHA256
	}
	return
}

func getMediaKeys(mediaKey []byte, appInfo MediaType) (iv, cipherKey, macKey, refKey []byte) {
	mediaKeyExpanded := hkdfutil.SHA256(mediaKey, nil, []byte(appInfo), 112)
	return mediaKeyExpanded[:16], mediaKeyExpanded[16:48], mediaKeyExpanded[48:80], mediaKeyExpanded[80:]
}

func shouldRetryMediaDownload(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	var httpErr DownloadHTTPError
	return errors.As(err, &netErr) ||
		strings.HasPrefix(err.Error(), "stream error:") || // hacky check for http2 errors
		(errors.As(err, &httpErr) && retryafter.Should(httpErr.StatusCode, true))
}

// ⛔ `encrypted` E UM PARAMETRO PROPRIO PORQUE O PREDICADO ANTIGO ESTAVA ERRADO.
//
// Ate 2026-09-07 este ramo decidia por `checksum == nil` — ou seja, tratava "nao tenho
// hash de integridade" como "nao esta cifrado". Sao coisas diferentes: uma mensagem que
// REFERENCIA media ja existente (reencaminhada, ou com `thumbnailDirectPath` e sem `URL`)
// chega com `mediaKey` e SEM `fileEncSHA256`, porque quem a enviou nao foi quem a cifrou.
//
// Com o predicado antigo essa mensagem tomava o ramo simples: os 10 bytes finais do MAC
// nunca eram separados, `mac` ficava nil, e `validateMedia` comparava contra nil ->
// ErrInvalidMediaHMAC, em TODOS os hosts, para sempre. Medido em producao (07/09/2026):
// 54 de 56 falhas de media de entrada tinham `thumbnailDirectPath`; entre as mensagens
// com esse campo, 31% perdiam-se. O nome do erro engana — o HMAC nao estava errado, nao
// tinha sido extraido.
//
// ⚠️ E o defeito era maior do que o erro que reportava: como o MAC ficava DENTRO do
// ciphertext, quem "consertasse" apenas a validacao do HMAC obteria media CORROMPIDA em
// silencio, que e pior do que a perda.
func (cli *Client) downloadPossiblyEncryptedMediaWithRetries(ctx context.Context, url string, encrypted bool, checksum []byte) (file, mac []byte, err error) {
	for retryNum := range 5 {
		if !encrypted {
			file, err = cli.downloadMedia(ctx, url)
		} else {
			file, mac, err = cli.downloadEncryptedMedia(ctx, url, checksum)
		}
		if err == nil || !shouldRetryMediaDownload(err) {
			return
		}
		retryDuration := time.Duration(retryNum+1) * time.Second
		if httpErr, ok := errors.AsType[DownloadHTTPError](err); ok {
			retryDuration = retryafter.Parse(httpErr.Response.Header.Get("Retry-After"), retryDuration)
		}
		cli.Log.Warnf("Failed to download media due to network error: %v, retrying in %s...", err, retryDuration)
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(retryDuration):
		}
	}
	return
}

func (cli *Client) doMediaDownloadRequest(ctx context.Context, url string) (*http.Response, error) {
	if cli == nil {
		return nil, ErrClientIsNil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare request: %w", err)
	}
	req.Header.Set("Origin", cli.getMediaOrigin())
	req.Header.Set("Referer", cli.getMediaOrigin()+"/")
	if userAgent := cli.getUserAgent(); userAgent != "" {
		req.Header.Set("User-Agent", cli.getUserAgent())
	}
	resp, err := cli.mediaHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, DownloadHTTPError{Response: resp}
	}
	return resp, nil
}

func (cli *Client) downloadMedia(ctx context.Context, url string) ([]byte, error) {
	resp, err := cli.doMediaDownloadRequest(ctx, url)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return data, err
}

const mediaHMACLength = 10

// ⚠️ `checksum` NIL E LEGITIMO, e a consequencia esta declarada aqui de proposito.
//
// Esta funcao faz DUAS coisas: separa o MAC dos bytes E verifica o `fileEncSHA256`. Com
// checksum nil continua a separar o MAC — que e o que torna a decifra possivel — e SALTA
// a verificacao de integridade do blob cifrado, porque nao ha hash contra o qual verificar.
//
// ⛔ Isso e MENOS verificacao do que o caminho normal, e e aceite conscientemente: o HMAC
// continua a proteger contra bytes adulterados; o que se perde e a deteccao precoce de um
// download corrompido, que passa a aparecer como ErrInvalidMediaHMAC em vez de
// ErrInvalidMediaEncSHA256. A alternativa era recusar a media por completo, que e a perda
// que este conserto existe para fechar. NAO restaurar a guarda sem reabrir esta decisao.
func (cli *Client) downloadEncryptedMedia(ctx context.Context, url string, checksum []byte) (file, mac []byte, err error) {
	if checksum != nil && len(checksum) != 32 {
		return nil, nil, fmt.Errorf("invalid checksum length: expected 32, got %d", len(checksum))
	}
	data, err := cli.downloadMedia(ctx, url)
	if err != nil {
		return
	} else if len(data) <= mediaHMACLength {
		err = ErrTooShortFile
		return
	}
	file, mac = data[:len(data)-mediaHMACLength], data[len(data)-mediaHMACLength:]
	if checksum != nil && sha256.Sum256(data) != *(*[32]byte)(checksum) {
		err = ErrInvalidMediaEncSHA256
	}
	return
}

func validateMedia(iv, file, macKey, mac []byte) error {
	h := hmac.New(sha256.New, macKey)
	h.Write(iv)
	h.Write(file)
	if !hmac.Equal(h.Sum(nil)[:mediaHMACLength], mac) {
		return ErrInvalidMediaHMAC
	}
	return nil
}
