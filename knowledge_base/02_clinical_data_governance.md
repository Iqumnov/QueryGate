# Стандарт качества и нормализации мастер-данных (SOP-DQ-12)

- Дубликаты контрагентов из SAP ERP и CRM/SFA объединяются по единому ключу ИНН (`inn_tax_id`) в эталонную запись справочника `dim_customer_golden` (Duplicate legal entities across SAP ERP and CRM/SFA must be consolidated under canonical Tax ID inn_tax_id in dim_customer_golden).
- Заказы с пустым ID, неположительной ценой, отрицательным количеством, неверной датой, неподдерживаемой валютой или неизвестным SKU попадают в карантин `quarantine_orders` и не включаются в управленческие витрины.
- Персональные данные (телефоны, email, номера банковских карт, ИНН) автоматически маскируются перед передачей запросов во внешние LLM и сохранением трассировок (PII must be masked before routing prompts to external LLM endpoints).
