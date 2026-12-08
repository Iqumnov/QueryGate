# Инструкция L2/L3 по разбору сбоев ERP и вебхуков (SOP-OPS-07)

- Сбои доставки вебхуков длительностью более **30 минут** (`SAP_ERP`) или **60 минут** (`SFA_MOBILE`) поднимают инцидент уровня P2 и алерт `comdwh_dlq_pending_events > 0` (Webhook integration failures exceeding 30 minutes trigger a P2 SLA breach alert).
- При кодах HTTP `504` (таймаут шлюза) и `429` (превышение лимита запросов) дежурный проверяет таблицу `integration_dlq` и выполняет идемпотентный повторный прогон через `/api/v1/ops/dlq/{event_id}/replay`.
- Повторная доставка сообщений безопасно гасится ограничением уникальности `ON CONFLICT(order_id)` в базе данных.
