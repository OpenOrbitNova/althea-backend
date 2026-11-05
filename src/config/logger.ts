import pino from 'pino';

export const createLogger = (logLevel: string = 'info', isDevelopment: boolean = false) => {
  return pino({
    level: logLevel,
    ...(isDevelopment
      ? {
          transport: {
            target: 'pino-pretty',
            options: {
              colorize: true,
              translateTime: 'SYS:standard',
              ignore: 'pid,hostname',
            },
          },
        }
      : {}),
  });
};

export type Logger = pino.Logger;
