# Регламент контроля бюджета и расходов SG&A (SOP-FIN-04)

- Превышение ежемесячного отклонения бюджета SG&A от факта более чем на **5.0%** в любом ЦФО требует эскалации в финансовый контроллинг в течение 2 рабочих дней (Monthly SG&A budget vs actual variance exceeding 5.0% in any cost center must be escalated to Finance Controlling within 2 business days).
- Разовые начисления на маркетинг или командировки свыше **500 000 RUB** требуют двойного согласования финдиректора в ERP до проводки счёта (Discretionary marketing or travel accruals above 500,000 RUB require dual VP Finance sign-off prior to invoice posting).
- Пересчёт валютных договоров в EUR и USD ведётся по курсам `dim_fx_rates` / ЦБ РФ с сохранением итоговых сумм в рублях в `fct_orders`.
