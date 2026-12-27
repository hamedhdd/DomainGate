FROM mcr.microsoft.com/dotnet/sdk:9.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/DomainGate.Relay.Protocol/ src/DomainGate.Relay.Protocol/
COPY src/DomainGate.Relay/ src/DomainGate.Relay/
RUN dotnet publish src/DomainGate.Relay/DomainGate.Relay.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:9.0
WORKDIR /app
RUN mkdir -p /app/data && chown -R $APP_UID:$APP_UID /app
USER $APP_UID
COPY --from=build /app/publish .
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DomainGate.Relay.dll"]
