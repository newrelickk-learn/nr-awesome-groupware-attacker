variable "account_id" {
  type        = number
  description = "New Relic account ID"
  default     = 8671392
}

variable "api_key" {
  type        = string
  description = "New Relic User API Key"
  sensitive   = true
}

variable "region" {
  type        = string
  description = "New Relic region (US or JP)"
  default     = "JP"
}
