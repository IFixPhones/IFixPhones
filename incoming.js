// iFixPhones: Twilio calls this when a customer texts the shop number.
// It sends no automatic answer back. The shop app picks up the text and shows it under Texts.
// In Twilio, set this function's visibility to Protected so only Twilio can call it.
exports.handler = function (context, event, callback) {
  const twiml = new Twilio.twiml.MessagingResponse();
  return callback(null, twiml);
};
