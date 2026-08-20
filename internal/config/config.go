package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

// Config holds runtime settings loaded from the environment / .env file.
type Config struct {
	DatabaseURL        string
	APIAddr            string
	WebOrigin          string
	OpenAIAPIKey       string
	OpenAIModel        string
	OpenAIBaseURL      string
	TelegramBotToken   string
	TelegramChatID     string
	DefaultScanProfile string
}

// Load reads optional .env then required environment variables.
// requireOpenAI should be true for agent binaries (Phase 6+); Phase 1 CLIs leave it false.
func Load(requireOpenAI bool) (*Config, error) {
	_ = godotenv.Load() // ignore missing .env; Compose / shell env still work

	cfg := &Config{
		DatabaseURL:        strings.TrimSpace(os.Getenv("DATABASE_URL")),
		APIAddr:            envOr("API_ADDR", ":8080"),
		WebOrigin:          envOr("WEB_ORIGIN", "http://localhost:5173"),
		OpenAIAPIKey:       strings.TrimSpace(os.Getenv("OPENAI_API_KEY")),
		OpenAIModel:        envOr("OPENAI_MODEL", "gpt-4o-mini"),
		OpenAIBaseURL:      strings.TrimSpace(os.Getenv("OPENAI_BASE_URL")),
		TelegramBotToken:   strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN")),
		TelegramChatID:     strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")),
		DefaultScanProfile: envOr("DEFAULT_SCAN_PROFILE", "safe"),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	if requireOpenAI && cfg.OpenAIAPIKey == "" {
		return nil, fmt.Errorf("OPENAI_API_KEY is required for agent binaries")
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
